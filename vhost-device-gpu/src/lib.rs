// Copyright 2024 Red Hat Inc
//
// SPDX-License-Identifier: Apache-2.0 or BSD-3-Clause

#![allow(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::cloned_ref_to_slice_refs,
    clippy::must_use_candidate
)]

pub mod device;
pub mod protocol;
// Module for backends
pub mod backend;
// Module for the common renderer trait
pub mod gpu_types;
pub mod renderer;
#[cfg(test)]
pub(crate) mod testutils;

#[cfg(feature = "backend-virgl")]
use std::fs::OpenOptions;
#[cfg(feature = "backend-virgl")]
use std::os::fd::OwnedFd;
#[cfg(feature = "backend-virgl")]
use std::os::unix::fs::OpenOptionsExt;
use std::{
    fmt::{Display, Formatter},
    path::{Path, PathBuf},
};

use bitflags::bitflags;
use clap::ValueEnum;
use log::info;
#[cfg(feature = "backend-gfxstream")]
use rutabaga_gfx::{RUTABAGA_CAPSET_GFXSTREAM_GLES, RUTABAGA_CAPSET_GFXSTREAM_VULKAN};
use thiserror::Error as ThisError;
use vhost_user_backend::VhostUserDaemon;
#[cfg(feature = "backend-virgl")]
use virglrenderer::{
    VIRGL_RENDERER_CAPSET_DRM, VIRGL_RENDERER_CAPSET_VENUS, VIRGL_RENDERER_CAPSET_VIRGL,
    VIRGL_RENDERER_CAPSET_VIRGL2,
};
use vm_memory::{GuestMemoryAtomic, GuestMemoryMmap};

use crate::{device::VhostUserGpuBackend, protocol::VIRTIO_GPU_MAX_SCANOUTS};

#[cfg(feature = "backend-virgl")]
pub const DEFAULT_VIRGLRENDER_CAPSET_MASK: GpuCapset = GpuCapset::ALL_VIRGLRENDERER_CAPSETS;

#[cfg(feature = "backend-gfxstream")]
pub const DEFAULT_GFXSTREAM_CAPSET_MASK: GpuCapset = GpuCapset::ALL_GFXSTREAM_CAPSETS;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum GpuMode {
    #[value(name = "virglrenderer", alias("virgl-renderer"))]
    #[cfg(feature = "backend-virgl")]
    VirglRenderer,
    #[cfg(feature = "backend-gfxstream")]
    Gfxstream,
    Null,
}

impl Display for GpuMode {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            #[cfg(feature = "backend-virgl")]
            Self::VirglRenderer => write!(f, "virglrenderer"),
            #[cfg(feature = "backend-gfxstream")]
            Self::Gfxstream => write!(f, "gfxstream"),
            Self::Null => write!(f, "null"),
        }
    }
}

bitflags! {
    /// A bitmask for representing supported gpu capability sets.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct GpuCapset: u64 {
        #[cfg(feature = "backend-virgl")]
        const VIRGL = 1 << VIRGL_RENDERER_CAPSET_VIRGL as u64;
        #[cfg(feature = "backend-virgl")]
        const VIRGL2 = 1 << VIRGL_RENDERER_CAPSET_VIRGL2 as u64;
        #[cfg(feature = "backend-virgl")]
        const VENUS = 1 << VIRGL_RENDERER_CAPSET_VENUS as u64;
        #[cfg(feature = "backend-virgl")]
        const DRM = 1 << VIRGL_RENDERER_CAPSET_DRM as u64;
        #[cfg(feature = "backend-virgl")]
        const ALL_VIRGLRENDERER_CAPSETS = Self::VIRGL.bits() | Self::VIRGL2.bits() | Self::VENUS.bits() | Self::DRM.bits();

        #[cfg(feature = "backend-gfxstream")]
        const GFXSTREAM_VULKAN = 1 << RUTABAGA_CAPSET_GFXSTREAM_VULKAN as u64;
        #[cfg(feature = "backend-gfxstream")]
        const GFXSTREAM_GLES = 1 << RUTABAGA_CAPSET_GFXSTREAM_GLES as u64;
        #[cfg(feature = "backend-gfxstream")]
        const ALL_GFXSTREAM_CAPSETS = Self::GFXSTREAM_VULKAN.bits() | Self::GFXSTREAM_GLES.bits();
    }
}

impl Display for GpuCapset {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        if self.is_empty() {
            return write!(f, "none");
        }

        let mut first = true;
        #[allow(unused_assignments)]
        for capset in self.iter() {
            if !first {
                write!(f, ", ")?;
            }
            first = false;

            match capset {
                #[cfg(feature = "backend-virgl")]
                Self::VIRGL => write!(f, "virgl")?,
                #[cfg(feature = "backend-virgl")]
                Self::VIRGL2 => write!(f, "virgl2")?,
                #[cfg(feature = "backend-virgl")]
                Self::VENUS => write!(f, "venus")?,
                #[cfg(feature = "backend-virgl")]
                Self::DRM => write!(f, "drm")?,
                #[cfg(feature = "backend-gfxstream")]
                Self::GFXSTREAM_VULKAN => write!(f, "gfxstream-vulkan")?,
                #[cfg(feature = "backend-gfxstream")]
                Self::GFXSTREAM_GLES => write!(f, "gfxstream-gles")?,
                _ => panic!("Unknown capset {:#x}", self.bits()),
            }
        }

        Ok(())
    }
}

impl GpuCapset {
    /// Return the number of enabled capsets
    pub const fn num_capsets(self) -> u32 {
        self.bits().count_ones()
    }
}

#[derive(Debug)]
/// This structure holds the configuration for the GPU backend
pub struct GpuConfig {
    gpu_mode: GpuMode,
    capset: GpuCapset,
    flags: GpuFlags,
    num_scanouts: u32,
    #[cfg(feature = "backend-virgl")]
    gpu_device_fd: Option<OwnedFd>,
}

#[derive(Debug, Default)]
pub struct GpuConfigBuilder {
    gpu_mode: Option<GpuMode>,
    capset: Option<GpuCapset>,
    flags: Option<GpuFlags>,
    #[cfg(feature = "backend-virgl")]
    gpu_device: Option<PathBuf>,
}

impl GpuConfigBuilder {
    pub fn set_gpu_mode(mut self, mode: GpuMode) -> Self {
        self.gpu_mode = Some(mode);
        self
    }

    pub fn set_capset(mut self, capset: GpuCapset) -> Self {
        self.capset = Some(capset);
        self
    }

    pub fn set_flags(mut self, flags: GpuFlags) -> Self {
        self.flags = Some(flags);
        self
    }

    #[cfg(feature = "backend-virgl")]
    pub fn set_gpu_device(mut self, gpu_device: PathBuf) -> Self {
        self.gpu_device = Some(gpu_device);
        self
    }

    fn validate_capset(gpu_mode: GpuMode, capset: GpuCapset) -> Result<(), GpuConfigError> {
        let supported_capset_mask = match gpu_mode {
            #[cfg(feature = "backend-virgl")]
            GpuMode::VirglRenderer => GpuCapset::ALL_VIRGLRENDERER_CAPSETS,
            #[cfg(feature = "backend-gfxstream")]
            GpuMode::Gfxstream => GpuCapset::ALL_GFXSTREAM_CAPSETS,
            GpuMode::Null => GpuCapset::empty(),
        };
        for capset in capset.iter() {
            if !supported_capset_mask.contains(capset) {
                return Err(GpuConfigError::CapsetUnsupportedByMode(gpu_mode, capset));
            }
        }

        Ok(())
    }

    pub fn build(self) -> Result<GpuConfig, GpuConfigError> {
        let gpu_mode = self.gpu_mode.ok_or(GpuConfigError::GpuModeRequired)?;
        let flags = self.flags.unwrap_or_default();
        let capset = self.capset.unwrap_or_else(|| match gpu_mode {
            #[cfg(feature = "backend-virgl")]
            GpuMode::VirglRenderer => DEFAULT_VIRGLRENDER_CAPSET_MASK,
            #[cfg(feature = "backend-gfxstream")]
            GpuMode::Gfxstream => DEFAULT_GFXSTREAM_CAPSET_MASK,
            GpuMode::Null => GpuCapset::empty(),
        });

        Self::validate_capset(gpu_mode, capset)?;

        #[cfg(feature = "backend-gfxstream")]
        if capset.contains(GpuCapset::GFXSTREAM_GLES) && !flags.use_gles {
            return Err(GpuConfigError::GlesRequiredByGfxstream);
        }

        #[cfg(feature = "backend-virgl")]
        if self.gpu_device.is_some() && !matches!(gpu_mode, GpuMode::VirglRenderer) {
            return Err(GpuConfigError::GpuDeviceNotSupportedByMode);
        }

        #[cfg(feature = "backend-virgl")]
        let gpu_device_fd = if let Some(gpu_device) = self.gpu_device {
            // Open DRM device with the same flags virglrenderer uses for GBM:
            // - O_NOCTTY: Don't make this the controlling terminal
            // - O_NONBLOCK: Non-blocking I/O (required for DRM ioctls)
            // This fd will be duplicated and passed to virglrenderer via get_drm_fd
            // callback
            let fd = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
                .open(&gpu_device)
                .map(Into::into)
                .map_err(|e| GpuConfigError::InvalidGpuDevice(gpu_device, e))?;
            Some(fd)
        } else {
            None
        };

        let num_scanouts = if flags.headless {
            0
        } else {
            VIRTIO_GPU_MAX_SCANOUTS
        };

        Ok(GpuConfig {
            gpu_mode,
            capset,
            flags,
            num_scanouts,
            #[cfg(feature = "backend-virgl")]
            gpu_device_fd,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct GpuFlags {
    pub use_egl: bool,
    pub use_glx: bool,
    pub use_gles: bool,
    pub use_surfaceless: bool,
    pub headless: bool,
}

impl GpuFlags {
    // `const` version of `default()`
    pub const fn new_default() -> Self {
        Self {
            use_egl: true,
            use_glx: false,
            use_gles: true,
            use_surfaceless: true,
            headless: false,
        }
    }
}

impl Default for GpuFlags {
    fn default() -> Self {
        Self::new_default()
    }
}

#[derive(Debug, ThisError)]
pub enum GpuConfigError {
    #[error("GPU mode is required")]
    GpuModeRequired,
    #[error("The mode {0} does not support {1} capset")]
    CapsetUnsupportedByMode(GpuMode, GpuCapset),
    #[error("Requested gfxstream-gles capset, but gles is disabled")]
    GlesRequiredByGfxstream,
    #[error("GPU device can only be specified when using virglrenderer mode")]
    GpuDeviceNotSupportedByMode,
    #[error("Failed to open GPU device '{0}': {1}")]
    InvalidGpuDevice(PathBuf, std::io::Error),
}

impl GpuConfig {
    pub const fn gpu_mode(&self) -> GpuMode {
        self.gpu_mode
    }

    pub const fn capsets(&self) -> GpuCapset {
        self.capset
    }

    pub const fn flags(&self) -> &GpuFlags {
        &self.flags
    }

    pub const fn num_scanouts(&self) -> u32 {
        self.num_scanouts
    }

    #[cfg(feature = "backend-virgl")]
    pub fn gpu_device_fd(&self) -> Option<&OwnedFd> {
        self.gpu_device_fd.as_ref()
    }
}

#[derive(Debug, ThisError)]
pub enum StartError {
    #[error("Could not create backend: {0}")]
    CouldNotCreateBackend(device::Error),
    #[error("Could not create daemon: {0}")]
    CouldNotCreateDaemon(vhost_user_backend::Error),
    #[error("Fatal error: {0}")]
    ServeFailed(vhost_user_backend::Error),
}

pub fn start_backend(socket_path: &Path, config: GpuConfig) -> Result<(), StartError> {
    info!("Starting backend");
    let backend = VhostUserGpuBackend::new(config).map_err(StartError::CouldNotCreateBackend)?;

    let mut daemon = VhostUserDaemon::new(
        "vhost-device-gpu-backend".to_string(),
        backend.clone(),
        GuestMemoryAtomic::new(GuestMemoryMmap::new()),
    )
    .map_err(StartError::CouldNotCreateDaemon)?;

    backend.set_epoll_handler(&daemon.get_epoll_handlers());

    daemon.serve(socket_path).map_err(StartError::ServeFailed)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use assert_matches::assert_matches;

    use super::*;

    #[cfg(feature = "backend-virgl")]
    fn assert_gpu_device_fails_for_mode(mode: GpuMode) {
        use std::path::PathBuf;

        let result = GpuConfigBuilder::default()
            .set_gpu_mode(mode)
            .set_gpu_device(PathBuf::from("/dev/dri/renderD128"))
            .set_flags(GpuFlags::default())
            .build();
        assert_matches!(result, Err(GpuConfigError::GpuDeviceNotSupportedByMode));
    }

    #[test]
    #[cfg(feature = "backend-virgl")]
    fn test_gpu_config_create_default_virglrenderer() {
        let config = GpuConfigBuilder::default()
            .set_gpu_mode(GpuMode::VirglRenderer)
            .set_flags(GpuFlags::default())
            .build()
            .unwrap();
        assert_eq!(config.gpu_mode(), GpuMode::VirglRenderer);
        assert_eq!(config.capsets(), DEFAULT_VIRGLRENDER_CAPSET_MASK);
    }

    #[test]
    #[cfg(feature = "backend-gfxstream")]
    fn test_gpu_config_create_default_gfxstream() {
        let config = GpuConfigBuilder::default()
            .set_gpu_mode(GpuMode::Gfxstream)
            .set_flags(GpuFlags::default())
            .build()
            .unwrap();
        assert_eq!(config.gpu_mode(), GpuMode::Gfxstream);
        assert_eq!(config.capsets(), DEFAULT_GFXSTREAM_CAPSET_MASK);
    }

    #[cfg(feature = "backend-gfxstream")]
    fn assert_invalid_gpu_config(mode: GpuMode, capset: GpuCapset, expected_capset: GpuCapset) {
        let result = GpuConfigBuilder::default()
            .set_gpu_mode(mode)
            .set_capset(capset)
            .set_flags(GpuFlags::new_default())
            .build();
        assert_matches!(
            result,
            Err(GpuConfigError::CapsetUnsupportedByMode(
                requested_mode,
                unsupported_capset
            )) if unsupported_capset == expected_capset && requested_mode == mode
        );
    }

    #[test]
    #[cfg(feature = "backend-virgl")]
    fn test_gpu_config_valid_combination() {
        let config = GpuConfigBuilder::default()
            .set_gpu_mode(GpuMode::VirglRenderer)
            .set_capset(GpuCapset::VIRGL2)
            .set_flags(GpuFlags::default())
            .build()
            .unwrap();
        assert_eq!(config.gpu_mode(), GpuMode::VirglRenderer);
    }

    #[test]
    #[cfg(feature = "backend-gfxstream")]
    fn test_gpu_config_invalid_combinations() {
        assert_invalid_gpu_config(
            GpuMode::VirglRenderer,
            GpuCapset::VIRGL2 | GpuCapset::GFXSTREAM_VULKAN,
            GpuCapset::GFXSTREAM_VULKAN,
        );

        assert_invalid_gpu_config(
            GpuMode::Gfxstream,
            GpuCapset::VIRGL2 | GpuCapset::GFXSTREAM_VULKAN,
            GpuCapset::VIRGL2,
        );
    }

    #[test]
    #[cfg(feature = "backend-gfxstream")]
    fn test_gles_required_by_gfxstream() {
        let capset = GpuCapset::GFXSTREAM_VULKAN | GpuCapset::GFXSTREAM_GLES;
        let flags = GpuFlags {
            use_gles: false,
            ..GpuFlags::new_default()
        };
        let result = GpuConfigBuilder::default()
            .set_gpu_mode(GpuMode::Gfxstream)
            .set_capset(capset)
            .set_flags(flags)
            .build();
        assert_matches!(result, Err(GpuConfigError::GlesRequiredByGfxstream));
    }

    #[test]
    #[cfg(feature = "backend-virgl")]
    fn test_gpu_device_only_with_virglrenderer() {
        assert_gpu_device_fails_for_mode(GpuMode::Null);

        #[cfg(feature = "backend-gfxstream")]
        assert_gpu_device_fails_for_mode(GpuMode::Gfxstream);
    }

    #[test]
    fn test_default_num_capsets() {
        #[cfg(feature = "backend-virgl")]
        assert_eq!(DEFAULT_VIRGLRENDER_CAPSET_MASK.num_capsets(), 4);
        #[cfg(feature = "backend-gfxstream")]
        assert_eq!(DEFAULT_GFXSTREAM_CAPSET_MASK.num_capsets(), 2);
    }

    #[test]
    #[cfg(feature = "backend-virgl")]
    fn test_capset_display_multiple() {
        let capset = GpuCapset::VIRGL | GpuCapset::VIRGL2;
        let output = capset.to_string();
        assert_eq!(output, "virgl, virgl2");
    }

    /// Check if display name of GpuMode is the same as the name in the CLI arg
    #[test]
    fn test_gpu_mode_display_eq_arg_name() {
        for mode in GpuMode::value_variants() {
            let mode_str = mode.to_string();
            let mode_from_str = GpuMode::from_str(&mode_str, false);
            assert_eq!(*mode, mode_from_str.unwrap());
        }
    }

    #[test]
    #[cfg(feature = "backend-virgl")]
    fn test_fail_listener() {
        // This will fail the listeners and thread will panic.
        let socket_name = Path::new("/proc/-1/nonexistent");
        let config = GpuConfigBuilder::default()
            .set_gpu_mode(GpuMode::VirglRenderer)
            .set_flags(GpuFlags::default())
            .build()
            .unwrap();

        assert_matches!(
            start_backend(socket_name, config).unwrap_err(),
            StartError::ServeFailed(_)
        );
    }
}
