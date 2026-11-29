// VIRTIO GPIO Emulation via vhost-user
//
// Copyright 2022 Linaro Ltd. All Rights Reserved.
//          Viresh Kumar <viresh.kumar@linaro.org>
//
// SPDX-License-Identifier: Apache-2.0 or BSD-3-Clause

#[cfg(target_env = "gnu")]
mod cli {
    use std::{path::PathBuf, process::exit};

    use clap::Parser;
    use env_logger::Env;
    use log::error;
    use vhost_device_gpio::{start_backend, DeviceConfig, Error, GpioConfiguration, Result};

    const GPIO_AFTER_HELP: &str = "Each device number here will be used to access the corresponding \
                                   /dev/gpiochipX or simulate a GPIO device with N pins (when feature \
                                   enabled). Example, \"-c 4 -l 3:s4:6:s1\"\n";

    #[derive(Parser, Debug)]
    #[clap(author, version, about, long_about = None, after_help = GPIO_AFTER_HELP)]
    struct GpioArgs {
        /// Location of vhost-user Unix domain socket. This is suffixed by
        /// 0,1,2..socket_count-1.
        #[clap(short, long)]
        socket_path: PathBuf,

        /// Number of guests (sockets) to connect to.
        #[clap(short = 'c', long, default_value_t = 1)]
        socket_count: usize,

        /// List of GPIO devices, one for each guest, in the format
        /// `[s]<N1>[:[s]<N2>]`.
        #[clap(short = 'l', long)]
        device_list: String,
    }

    impl TryFrom<GpioArgs> for GpioConfiguration {
        type Error = Error;

        fn try_from(args: GpioArgs) -> Result<Self> {
            if args.socket_count == 0 {
                return Err(Error::SocketCountInvalid(0));
            }

            let devices = DeviceConfig::try_from(args.device_list.as_str())?;

            if devices.len() != args.socket_count {
                return Err(Error::DeviceCountMismatch(args.socket_count, devices.len()));
            }

            Ok(GpioConfiguration {
                socket_path: args.socket_path,
                socket_count: args.socket_count,
                devices,
            })
        }
    }

    pub(crate) fn gpio_init() {
        let env = Env::default().filter_or("RUST_LOG", "info");
        env_logger::init_from_env(env);

        let result = GpioConfiguration::try_from(GpioArgs::parse()).and_then(start_backend);
        if let Err(e) = result {
            error!("Fatal error starting backend: {e}");
            exit(1);
        }
    }

    #[cfg(test)]
    mod tests {
        use assert_matches::assert_matches;

        use super::*;

        fn get_cmd_args(path: PathBuf, devices: &str, count: usize) -> GpioArgs {
            GpioArgs {
                socket_path: path,
                socket_count: count,
                device_list: devices.to_string(),
            }
        }

        #[test]
        fn test_gpio_parse_failure() {
            let socket_name = PathBuf::from("vgpio.sock");

            // Invalid device number
            let cmd_args = get_cmd_args(socket_name.clone(), "1:4d:5", 3);
            assert_matches!(
                GpioConfiguration::try_from(cmd_args).unwrap_err(),
                Error::ParseFailure(e) if e == "4d".parse::<u32>().unwrap_err()
            );

            // Zero socket count
            let cmd_args = get_cmd_args(socket_name.clone(), "1:4", 0);
            assert_matches!(
                GpioConfiguration::try_from(cmd_args).unwrap_err(),
                Error::SocketCountInvalid(0)
            );

            // Duplicate client address: 4
            let cmd_args = get_cmd_args(socket_name.clone(), "1:4:5:6:4", 5);
            assert_matches!(
                GpioConfiguration::try_from(cmd_args).unwrap_err(),
                Error::DeviceDuplicate(4)
            );

            // Device count mismatch
            let cmd_args = get_cmd_args(socket_name, "1:4:5:6", 5);
            assert_matches!(
                GpioConfiguration::try_from(cmd_args).unwrap_err(),
                Error::DeviceCountMismatch(5, 4)
            );
        }

        #[test]
        fn test_gpio_parse_successful() {
            let socket_name = PathBuf::from("vgpio.sock");

            // Match expected and actual configuration
            let cmd_args = get_cmd_args(socket_name.clone(), "1:4:32:21:5", 5);
            let config = GpioConfiguration::try_from(cmd_args).unwrap();

            let expected_config = GpioConfiguration {
                socket_count: 5,
                socket_path: socket_name,
                devices: DeviceConfig::try_from("1:4:32:21:5").unwrap(),
            };

            assert_eq!(config, expected_config);
        }
    }
}

#[cfg(target_env = "gnu")]
fn main() {
    cli::gpio_init()
}

// Rust vmm container (https://github.com/rust-vmm/rust-vmm-container) doesn't
// have tools to do a musl build at the moment, and adding that support is
// tricky as well to the container. Skip musl builds until the time pre-built
// libgpiod library is available for musl.
#[cfg(target_env = "musl")]
fn main() {}
