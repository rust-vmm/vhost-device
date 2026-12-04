// SPDX-License-Identifier: Apache-2.0 or BSD-3-Clause
//
// Helpers shared by the crate's unit tests.

use vhost_user_backend::{VringRwLock, VringT};
use virtio_bindings::bindings::virtio_ring::{VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};
use virtio_queue::{
    desc::{split::Descriptor as SplitDescriptor, RawDescriptor},
    mock::MockSplitQueue,
    Queue, QueueOwnedT,
};
use vm_memory::{
    Address, ByteValued, Bytes, GuestAddress, GuestAddressSpace, GuestMemoryAtomic, GuestMemoryMmap,
};

use crate::{
    virtio_sound::{VirtioSoundPcmHeader, VIRTIO_SND_S_OK},
    IOMessage, SoundDescriptorChain,
};

// Prepares a single chain of descriptors for request queue
fn prepare_desc_chain<R: ByteValued>(
    start_addr: GuestAddress,
    hdr: R,
    payload_len: u32,
    response_len: u32,
) -> SoundDescriptorChain {
    let mem = &GuestMemoryMmap::<()>::from_ranges(&[(start_addr, 0x1000)]).unwrap();
    let vq = MockSplitQueue::new(mem, 16);
    let mut next_addr = vq.desc_table().total_size() + 0x100;
    let mut index = 0;

    let desc_out = SplitDescriptor::new(
        next_addr,
        (std::mem::size_of::<R>() as u32)
            .checked_add(payload_len)
            .unwrap(),
        VRING_DESC_F_NEXT as u16,
        index + 1,
    );

    mem.write_obj::<R>(hdr, desc_out.addr()).unwrap();
    vq.desc_table()
        .store(index, RawDescriptor::from(desc_out))
        .unwrap();
    next_addr += u64::from(desc_out.len());
    index += 1;

    // In response descriptor
    let desc_in = RawDescriptor::from(SplitDescriptor::new(
        next_addr,
        response_len,
        VRING_DESC_F_WRITE as u16,
        0,
    ));
    vq.desc_table().store(index, desc_in).unwrap();

    // Put the descriptor index 0 in the first available ring position.
    mem.write_obj(0u16, vq.avail_addr().unchecked_add(4))
        .unwrap();

    // Set `avail_idx` to 1.
    mem.write_obj(1u16, vq.avail_addr().unchecked_add(2))
        .unwrap();

    // Create descriptor chain from pre-filled memory
    vq.create_queue::<Queue>()
        .unwrap()
        .iter(GuestMemoryAtomic::new(mem.clone()).memory())
        .unwrap()
        .next()
        .unwrap()
}

pub(crate) fn iomsg(payload_len: u32, response_len: u32) -> IOMessage {
    let hdr = VirtioSoundPcmHeader::default();
    let memr = GuestMemoryAtomic::new(
        GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap(),
    );
    let vring = VringRwLock::new(memr, 0x1000).unwrap();
    IOMessage {
        status: VIRTIO_SND_S_OK.into(),
        latency_bytes: 0.into(),
        used_len: 0.into(),
        desc_chain: prepare_desc_chain::<VirtioSoundPcmHeader>(
            GuestAddress(0),
            hdr,
            payload_len,
            response_len,
        ),
        vring,
    }
}
