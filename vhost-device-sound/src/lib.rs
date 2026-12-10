// Manos Pitsidianakis <manos.pitsidianakis@linaro.org>
// SPDX-License-Identifier: Apache-2.0 or BSD-3-Clause
//

#[cfg(test)]
pub fn init_logger() {
    std::env::set_var("RUST_LOG", "trace");
    let _ = env_logger::builder().is_test(true).try_init();
}

pub mod args;
pub mod audio_backends;
pub mod device;
pub mod stream;
pub mod virtio_sound;

use std::{convert::TryFrom, io::Error as IoError, mem::size_of, sync::Arc};

pub use args::BackendType;
pub use stream::Stream;
use thiserror::Error as ThisError;
use vhost::vhost_user::Listener;
use vhost_user_backend::{VhostUserDaemon, VringRwLock, VringT};
use virtio_sound::*;
use vm_memory::{ByteValued, GuestMemoryAtomic, GuestMemoryLoadGuard, GuestMemoryMmap, Le32};

use crate::device::VhostUserSoundBackend;

pub const SUPPORTED_FORMATS: u64 = (1 << VIRTIO_SND_PCM_FMT_U8)
    | (1 << VIRTIO_SND_PCM_FMT_S16)
    | (1 << VIRTIO_SND_PCM_FMT_S24)
    | (1 << VIRTIO_SND_PCM_FMT_S32);

/// Bytes per sample of a virtio-snd PCM format.
///
/// `IMA_ADPCM` is compressed and has no fixed sample size, so it isn't handled.
pub const fn sample_bytes(format: u8) -> u32 {
    match format {
        VIRTIO_SND_PCM_FMT_MU_LAW
        | VIRTIO_SND_PCM_FMT_A_LAW
        | VIRTIO_SND_PCM_FMT_S8
        | VIRTIO_SND_PCM_FMT_U8
        | VIRTIO_SND_PCM_FMT_DSD_U8 => 1,
        VIRTIO_SND_PCM_FMT_S16 | VIRTIO_SND_PCM_FMT_U16 | VIRTIO_SND_PCM_FMT_DSD_U16 => 2,
        VIRTIO_SND_PCM_FMT_S18_3
        | VIRTIO_SND_PCM_FMT_U18_3
        | VIRTIO_SND_PCM_FMT_S20_3
        | VIRTIO_SND_PCM_FMT_U20_3
        | VIRTIO_SND_PCM_FMT_S24_3
        | VIRTIO_SND_PCM_FMT_U24_3 => 3,
        VIRTIO_SND_PCM_FMT_S20
        | VIRTIO_SND_PCM_FMT_U20
        | VIRTIO_SND_PCM_FMT_S24
        | VIRTIO_SND_PCM_FMT_U24
        | VIRTIO_SND_PCM_FMT_S32
        | VIRTIO_SND_PCM_FMT_U32
        | VIRTIO_SND_PCM_FMT_FLOAT
        | VIRTIO_SND_PCM_FMT_DSD_U32
        | VIRTIO_SND_PCM_FMT_IEC958_SUBFRAME => 4,
        VIRTIO_SND_PCM_FMT_FLOAT64 => 8,
        // We check if a format value is supported in PCM_SET_PARAMS so it should never
        // have an unknown value.
        _ => unreachable!(),
    }
}

pub const SUPPORTED_RATES: u64 = (1 << VIRTIO_SND_PCM_RATE_8000)
    | (1 << VIRTIO_SND_PCM_RATE_11025)
    | (1 << VIRTIO_SND_PCM_RATE_16000)
    | (1 << VIRTIO_SND_PCM_RATE_22050)
    | (1 << VIRTIO_SND_PCM_RATE_32000)
    | (1 << VIRTIO_SND_PCM_RATE_44100)
    | (1 << VIRTIO_SND_PCM_RATE_48000);

use virtio_queue::DescriptorChain;
pub type SoundDescriptorChain = DescriptorChain<GuestMemoryLoadGuard<GuestMemoryMmap<()>>>;
pub type Result<T> = std::result::Result<T, Error>;

/// Stream direction.
///
/// Equivalent to `VIRTIO_SND_D_OUTPUT` and `VIRTIO_SND_D_INPUT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Direction {
    /// [`VIRTIO_SND_D_OUTPUT`]
    Output = VIRTIO_SND_D_OUTPUT,
    /// [`VIRTIO_SND_D_INPUT`]
    Input = VIRTIO_SND_D_INPUT,
}

impl TryFrom<u8> for Direction {
    type Error = Error;

    fn try_from(val: u8) -> std::result::Result<Self, Self::Error> {
        Ok(match val {
            virtio_sound::VIRTIO_SND_D_OUTPUT => Self::Output,
            virtio_sound::VIRTIO_SND_D_INPUT => Self::Input,
            other => {
                return Err(Error::InvalidMessageValue(
                    stringify!(Direction),
                    other.into(),
                ))
            }
        })
    }
}

/// Queue index.
///
/// Type safe enum for CONTROL_QUEUE_IDX, EVENT_QUEUE_IDX, TX_QUEUE_IDX,
/// RX_QUEUE_IDX.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum QueueIdx {
    #[doc(alias = "CONTROL_QUEUE_IDX")]
    Control = virtio_sound::CONTROL_QUEUE_IDX,
    #[doc(alias = "EVENT_QUEUE_IDX")]
    Event = virtio_sound::EVENT_QUEUE_IDX,
    #[doc(alias = "TX_QUEUE_IDX")]
    Tx = virtio_sound::TX_QUEUE_IDX,
    #[doc(alias = "RX_QUEUE_IDX")]
    Rx = virtio_sound::RX_QUEUE_IDX,
}

impl TryFrom<u16> for QueueIdx {
    type Error = Error;

    fn try_from(val: u16) -> std::result::Result<Self, Self::Error> {
        Ok(match val {
            virtio_sound::CONTROL_QUEUE_IDX => Self::Control,
            virtio_sound::EVENT_QUEUE_IDX => Self::Event,
            virtio_sound::TX_QUEUE_IDX => Self::Tx,
            virtio_sound::RX_QUEUE_IDX => Self::Rx,
            other => return Err(Error::InvalidMessageValue(stringify!(QueueIdx), other)),
        })
    }
}

/// Custom error types
#[derive(Debug, ThisError)]
pub enum Error {
    #[error("Notification send failed")]
    SendNotificationFailed,
    #[error("Descriptor not found")]
    DescriptorNotFound,
    #[error("Descriptor read failed")]
    DescriptorReadFailed,
    #[error("Descriptor write failed")]
    DescriptorWriteFailed,
    #[error("Failed to handle event other than EPOLLIN event")]
    HandleEventNotEpollIn,
    #[error("Failed to handle unknown event with id {0}")]
    HandleUnknownEvent(u16),
    #[error("Invalid control message code {0}")]
    InvalidControlMessage(u32),
    #[error("Invalid value in {0}: {1}")]
    InvalidMessageValue(&'static str, u16),
    #[error("Failed to create a new EventFd")]
    EventFdCreate(IoError),
    #[error("Request missing data buffer")]
    SoundReqMissingData,
    #[error("Audio backend not supported")]
    AudioBackendNotSupported,
    #[error("Audio backend unexpected error: {0}")]
    UnexpectedAudioBackendError(Box<dyn std::error::Error + Send + Sync + 'static>),
    #[error("Audio backend configuration not supported")]
    UnexpectedAudioBackendConfiguration,
    #[error("No memory configured")]
    NoMemoryConfigured,
    #[error("Invalid virtio_snd_hdr size, expected: {0}, found: {1}")]
    UnexpectedSoundHeaderSize(usize, u32),
    #[error("Received unexpected readable descriptor at index {0}")]
    UnexpectedDescriptorCount(usize),
    #[error("Protocol or device error: {0}")]
    Stream(stream::Error),
    #[error("Stream with id {0} not found")]
    StreamWithIdNotFound(u32),
    #[error("Channel number not supported: {0}")]
    ChannelNotSupported(u8),
    #[error("Could not create daemon: {0}")]
    CouldNotCreateDaemon(String),
    #[error("Fatal error: {0}")]
    ServeFailed(String),
}

impl From<Error> for IoError {
    fn from(e: Error) -> Self {
        Self::other(e)
    }
}

impl From<stream::Error> for Error {
    fn from(val: stream::Error) -> Self {
        Self::Stream(val)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct InvalidControlMessage(u32);

impl std::fmt::Display for InvalidControlMessage {
    fn fmt(&self, fmt: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(fmt, "Invalid control message code {}", self.0)
    }
}

impl From<InvalidControlMessage> for crate::Error {
    fn from(val: InvalidControlMessage) -> Self {
        Self::InvalidControlMessage(val.0)
    }
}

impl std::error::Error for InvalidControlMessage {}

#[derive(Copy, Debug, Clone, Eq, PartialEq)]
#[repr(u32)]
pub enum ControlMessageKind {
    JackInfo = 1,
    JackRemap = 2,
    PcmInfo = 0x0100,
    PcmSetParams = 0x0101,
    PcmPrepare = 0x0102,
    PcmRelease = 0x0103,
    PcmStart = 0x0104,
    PcmStop = 0x0105,
    ChmapInfo = 0x0200,
}

impl TryFrom<Le32> for ControlMessageKind {
    type Error = InvalidControlMessage;

    fn try_from(val: Le32) -> std::result::Result<Self, Self::Error> {
        Ok(match u32::from(val) {
            VIRTIO_SND_R_JACK_INFO => Self::JackInfo,
            VIRTIO_SND_R_JACK_REMAP => Self::JackRemap,
            VIRTIO_SND_R_PCM_INFO => Self::PcmInfo,
            VIRTIO_SND_R_PCM_SET_PARAMS => Self::PcmSetParams,
            VIRTIO_SND_R_PCM_PREPARE => Self::PcmPrepare,
            VIRTIO_SND_R_PCM_RELEASE => Self::PcmRelease,
            VIRTIO_SND_R_PCM_START => Self::PcmStart,
            VIRTIO_SND_R_PCM_STOP => Self::PcmStop,
            VIRTIO_SND_R_CHMAP_INFO => Self::ChmapInfo,
            other => return Err(InvalidControlMessage(other)),
        })
    }
}

#[derive(Debug, Clone)]
/// This structure is the public API through which an external program
/// is allowed to configure the backend.
pub struct SoundConfig {
    /// use multiple threads to handle the virtqueues
    multi_thread: bool,
    /// audio backend variant
    audio_backend: BackendType,
    /// offer an input (capture) stream to the guest
    capture: bool,
}

impl SoundConfig {
    /// Create a new instance of the SoundConfig struct, containing the
    /// parameters to be fed into the sound-backend server.
    pub const fn new(multi_thread: bool, audio_backend: BackendType) -> Self {
        Self {
            multi_thread,
            audio_backend,
            capture: true,
        }
    }

    /// Set whether the guest gets an input (capture) stream.
    pub const fn with_capture(mut self, capture: bool) -> Self {
        self.capture = capture;
        self
    }

    pub const fn get_audio_backend(&self) -> BackendType {
        self.audio_backend
    }

    pub const fn get_capture(&self) -> bool {
        self.capture
    }
}

pub struct IOMessage {
    status: std::sync::atomic::AtomicU32,
    pub used_len: std::sync::atomic::AtomicU32,
    pub latency_bytes: std::sync::atomic::AtomicU32,
    desc_chain: SoundDescriptorChain,
    vring: VringRwLock,
}

impl IOMessage {
    /// Writes the status into the last writable bytes of the chain.
    fn write_status(&self, resp: VirtioSoundPcmStatus) -> bool {
        let mem = self.desc_chain.memory();

        let mut writer = match self.desc_chain.clone().writer(mem) {
            Ok(writer) => writer,
            Err(err) => {
                log::error!("Error::DescriptorReadFailed: {err}");
                return false;
            }
        };

        let Some(offset) = writer
            .available_bytes()
            .checked_sub(size_of::<VirtioSoundPcmStatus>())
        else {
            log::error!(
                "Descriptor chain {} has no room for the status",
                self.desc_chain.head_index()
            );
            return false;
        };

        let mut writer_status = match writer.split_at(offset) {
            Ok(writer_status) => writer_status,
            Err(err) => {
                log::error!("Error::DescriptorReadFailed: {err}");
                return false;
            }
        };

        if let Err(err) = writer_status.write_obj(resp) {
            log::error!("Error::DescriptorWriteFailed: {err}");
            return false;
        }
        true
    }
}

impl Drop for IOMessage {
    fn drop(&mut self) {
        let resp = VirtioSoundPcmStatus {
            status: self.status.load(std::sync::atomic::Ordering::SeqCst).into(),
            latency_bytes: self
                .latency_bytes
                .load(std::sync::atomic::Ordering::SeqCst)
                .into(),
        };
        let used_len: u32 = self.used_len.load(std::sync::atomic::Ordering::SeqCst);
        log::trace!("dropping IOMessage {resp:?}");

        // Return the chain even without a status, or the guest waits for it forever.
        let len = if self.write_status(resp) {
            resp.as_slice().len() as u32 + used_len
        } else {
            0
        };
        if let Err(err) = self.vring.add_used(self.desc_chain.head_index(), len) {
            log::error!("Couldn't add used bytes count to vring: {err}");
        }
        if let Err(err) = self.vring.signal_used_queue() {
            log::error!("Couldn't signal used queue: {err}");
        }
    }
}

/// This is the public API through which an external program starts the
/// vhost-device-sound backend server.
pub fn start_backend_server(listener: &mut Listener, config: SoundConfig) -> Result<()> {
    log::trace!("Using config {:?}.", &config);
    let backend = Arc::new(VhostUserSoundBackend::new(config).unwrap());

    let mut daemon = VhostUserDaemon::new(
        String::from("vhost-device-sound"),
        Arc::clone(&backend),
        GuestMemoryAtomic::new(GuestMemoryMmap::new()),
    )
    .map_err(|e| Error::CouldNotCreateDaemon(e.to_string()))?;

    log::trace!("Starting daemon.");

    daemon
        .start(listener)
        .map_err(|e| Error::ServeFailed(e.to_string()))?;

    let result = daemon.wait();

    backend.send_exit_event();

    if !matches!(
        result,
        Err(vhost_user_backend::Error::HandleRequest(
            vhost::vhost_user::Error::Disconnected | vhost::vhost_user::Error::PartialMessage
        ))
    ) {
        return result.map_err(|e| Error::ServeFailed(e.to_string()));
    }
    log::warn!("vhost-user connection closed, waiting for new connection");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use vm_memory::{GuestMemoryAtomic, GuestMemoryMmap};

    use super::*;
    use crate::ControlMessageKind;

    #[test]
    fn test_sample_bytes() {
        // Formats the device advertises.
        assert_eq!(sample_bytes(VIRTIO_SND_PCM_FMT_U8), 1);
        assert_eq!(sample_bytes(VIRTIO_SND_PCM_FMT_S16), 2);
        assert_eq!(sample_bytes(VIRTIO_SND_PCM_FMT_S24), 4);
        assert_eq!(sample_bytes(VIRTIO_SND_PCM_FMT_S32), 4);

        // 24 bits packed in 3 bytes vs. stored in a 32-bit container.
        assert_eq!(sample_bytes(VIRTIO_SND_PCM_FMT_S24_3), 3);
        assert_eq!(sample_bytes(VIRTIO_SND_PCM_FMT_U24_3), 3);
        assert_eq!(sample_bytes(VIRTIO_SND_PCM_FMT_U24), 4);

        // 20 bits packed in 3 bytes vs. stored in a 32-bit container.
        assert_eq!(sample_bytes(VIRTIO_SND_PCM_FMT_S20_3), 3);
        assert_eq!(sample_bytes(VIRTIO_SND_PCM_FMT_S20), 4);

        assert_eq!(sample_bytes(VIRTIO_SND_PCM_FMT_FLOAT64), 8);
    }

    #[test]
    #[should_panic]
    fn test_sample_bytes_unsupported() {
        sample_bytes(VIRTIO_SND_PCM_FMT_IMA_ADPCM);
    }

    #[test]
    fn test_sound_server() {
        crate::init_logger();

        let config = SoundConfig::new(false, BackendType::Null);

        let backend = Arc::new(VhostUserSoundBackend::new(config).unwrap());
        let daemon = VhostUserDaemon::new(
            String::from("vhost-device-sound"),
            backend.clone(),
            GuestMemoryAtomic::new(GuestMemoryMmap::new()),
        )
        .unwrap();

        let vring_workers = daemon.get_epoll_handlers();

        // VhostUserSoundBackend support a single thread that handles the TX and RX
        // queues
        assert_eq!(backend.threads.len(), 1);

        assert_eq!(vring_workers.len(), backend.threads.len());
    }

    #[test]
    fn test_control_message_kind_try_from() {
        crate::init_logger();
        assert_eq!(
            ControlMessageKind::try_from(<u32 as Into<Le32>>::into(VIRTIO_SND_R_JACK_INFO)),
            Ok(ControlMessageKind::JackInfo)
        );
        assert_eq!(
            ControlMessageKind::try_from(<u32 as Into<Le32>>::into(VIRTIO_SND_R_PCM_INFO)),
            Ok(ControlMessageKind::PcmInfo)
        );
        assert_eq!(
            ControlMessageKind::try_from(<u32 as Into<Le32>>::into(VIRTIO_SND_R_CHMAP_INFO)),
            Ok(ControlMessageKind::ChmapInfo)
        );
        assert_eq!(
            ControlMessageKind::try_from(<u32 as Into<Le32>>::into(VIRTIO_SND_R_PCM_SET_PARAMS)),
            Ok(ControlMessageKind::PcmSetParams)
        );
    }

    #[test]
    fn test_control_message_kind_try_from_invalid() {
        crate::init_logger();
        // Test an invalid value that should result in an InvalidControlMessage error
        let invalid_value: u32 = 0x1101;
        assert_eq!(
            ControlMessageKind::try_from(<u32 as Into<Le32>>::into(invalid_value)),
            Err(InvalidControlMessage(invalid_value))
        );
    }

    #[test]
    fn test_try_from_valid_output() {
        crate::init_logger();
        let val = virtio_sound::VIRTIO_SND_D_OUTPUT;
        assert_eq!(Direction::try_from(val).unwrap(), Direction::Output);

        let val = virtio_sound::VIRTIO_SND_D_INPUT;
        assert_eq!(Direction::try_from(val).unwrap(), Direction::Input);

        let val = 42;
        Direction::try_from(val).unwrap_err();

        assert_eq!(
            QueueIdx::try_from(virtio_sound::CONTROL_QUEUE_IDX).unwrap(),
            QueueIdx::Control
        );
        assert_eq!(
            QueueIdx::try_from(virtio_sound::EVENT_QUEUE_IDX).unwrap(),
            QueueIdx::Event
        );
        assert_eq!(
            QueueIdx::try_from(virtio_sound::TX_QUEUE_IDX).unwrap(),
            QueueIdx::Tx
        );
        assert_eq!(
            QueueIdx::try_from(virtio_sound::RX_QUEUE_IDX).unwrap(),
            QueueIdx::Rx
        );
        let val = virtio_sound::NUM_QUEUES;
        QueueIdx::try_from(val).unwrap_err();
    }

    #[test]
    fn test_display() {
        crate::init_logger();
        let error = InvalidControlMessage(42);
        let formatted_error = format!("{error}");
        assert_eq!(formatted_error, "Invalid control message code 42");
    }

    #[test]
    fn test_into_error() {
        crate::init_logger();
        let error = InvalidControlMessage(42);
        let _error: Error = error.into();

        // Test from stream Error
        let stream_error = stream::Error::DescriptorReadFailed;
        let _error: Error = stream_error.into();
    }
}
