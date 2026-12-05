# Changelog
## Unreleased

### Added

- Let other crates serve their own lines through the public
  `GpioDevice` trait, `GpioController` and `VhostUserGpioBackend`

### Changed

- Split into a library crate and a binary crate

### Fixed

- [[#981]](https://github.com/rust-vmm/vhost-device/issues/981) vhost-device-gpio: Return 1 for active lines in `GET_VALUE`

### Deprecated

## v0.1.0

First release

