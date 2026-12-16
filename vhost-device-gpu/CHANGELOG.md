# Changelog
## Unreleased

### Added

### Changed

### Fixed

### Deprecated

## v0.3.0

### Added

- [[#1027]] (https://github.com/rust-vmm/vhost-device/pull/1027) vhost-device-gpu: Add VIRTIO_GPU_CAPSET_DRM support
- [[#988]] (https://github.com/rust-vmm/vhost-device/pull/988) vhost-device-gpu: Add blob resource support and Venus capset for virglrenderer backend
- [[#945]] (https://github.com/rust-vmm/vhost-device/pull/945) Implement RESOURCE_ASSIGN_UUID command
- [[#932]] (https://github.com/rust-vmm/vhost-device/pull/932) vhost-device-gpu: Add support for GPU device path
- [[#927]] (https://github.com/rust-vmm/vhost-device/pull/927) vhost-device-gpu: Introduce headless mode

### Changed

- [[#1040]] (https://github.com/rust-vmm/vhost-device/pull/1040) vhost-device-gpu: Bump to virglrenderer 0.1.7 and enable DRM init
- [[#1026]] (https://github.com/rust-vmm/vhost-device/pull/1026) vhost-device-gpu: Set num_scanouts to 0 in headless mode
- [[#1017]] (https://github.com/rust-vmm/vhost-device/pull/1017) gpu: bump backing entry limit to 16384 matching QEMU
- [[#931]] (https://github.com/rust-vmm/vhost-device/pull/931) vhost-device-gpu: Refactor GpuConfig creation

### Fixed
- [[#969] (https://github.com/rust-vmm/vhost-device/pull/970) vhost-device-gpu: Fix get_capset_info parameter
- [[#967] (https://github.com/rust-vmm/vhost-device/pull/967) vhost-device-gpu: Fix DRM device selection with --gpu-device option

### Deprecated

## v0.2.0

### Added

- [[#867]] (https://github.com/rust-vmm/vhost-device/pull/867) vhost-device-gpu: adds support for VHOST_USER_GPU_DMABUF_SCANOUT

### Changed

- [[#916]] (https://github.com/rust-vmm/vhost-device/pull/916) vhost-device-gpu: Adapt to updated virglrenderer API
- [[#852]] (https://github.com/rust-vmm/vhost-device/pull/890) vhost-device-gpu: Refactor vhost-device-gpu
- [[#878]] (https://github.com/rust-vmm/vhost-device/pull/878) chore(vhost-device-gpu): bump rutabaga_gfx to 0.1.71 with API updates

### Fixed

- [[#872]] (https://github.com/rust-vmm/vhost-device/pull/872) Various --no-default-feature fixups and cosmetics for the readme

### Deprecated

## v0.1.0

First release with virglrenderer and gfxstream backends
