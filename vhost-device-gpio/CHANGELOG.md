# Changelog
## Unreleased

### Added

- Let other crates serve their own lines through the public
  `GpioDevice` trait, `GpioController` and `VhostUserGpioBackend`

- `GpioDevice::wait_started()` and `wait_finished()` tell a
  device when a thread waits for an interrupt on one of its lines

### Changed

- Split into a library crate and a binary crate

### Fixed

- [[#981]](https://github.com/rust-vmm/vhost-device/issues/981) vhost-device-gpio: Return 1 for active lines in `GET_VALUE`

- Refuse line names that contain NUL, which would split the names
  the guest reads

### Deprecated

## v0.1.0

First release

