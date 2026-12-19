// VIRTIO I2C Emulation via vhost-user
//
// Copyright 2021 Linaro Ltd. All Rights Reserved.
//          Viresh Kumar <viresh.kumar@linaro.org>
//
// SPDX-License-Identifier: Apache-2.0 or BSD-3-Clause

use std::{path::PathBuf, process::exit};

use clap::Parser;
use log::error;
use vhost_device_i2c::{start_backend, AdapterConfig, Error, I2cConfiguration, Result};

#[derive(Parser, Debug)]
#[clap(author, version, about, long_about = None)]
struct I2cArgs {
    /// Location of vhost-user Unix domain socket. This is suffixed by
    /// 0,1,2..socket_count-1.
    #[clap(short, long, value_name = "SOCKET")]
    socket_path: PathBuf,

    /// Number of guests (sockets) to connect to.
    #[clap(short = 'c', long, default_value_t = 1)]
    socket_count: usize,

    /// List of I2C bus and clients in format
    /// `<bus-name>:<client_addr>[:<client_addr>][,<bus-name>:<client_addr>[:
    /// <client_addr>]]`.
    #[clap(short = 'l', long)]
    device_list: String,
}

impl TryFrom<I2cArgs> for I2cConfiguration {
    type Error = Error;

    fn try_from(args: I2cArgs) -> Result<Self> {
        use std::borrow::Cow;

        if args.socket_count == 0 {
            return Err(Error::SocketCountInvalid(0));
        }

        let absolute_socket_path = if !args.socket_path.is_absolute() {
            if let Ok(cwd) = std::env::current_dir() {
                Cow::Owned(cwd.join(&args.socket_path))
            } else {
                Cow::Borrowed(&args.socket_path)
            }
        } else {
            Cow::Borrowed(&args.socket_path)
        };

        if let Some(parent_dir) = absolute_socket_path.parent() {
            if !parent_dir.exists() {
                return Err(Error::PathParseFailure(
                    args.socket_path.clone(),
                    format!(
                        "Parent directory `{}` does not exist.",
                        parent_dir.display()
                    ),
                ));
            }
            if !parent_dir.is_dir() {
                return Err(Error::PathParseFailure(
                    args.socket_path.clone(),
                    format!("`{}` is a file, not a directory.", parent_dir.display()),
                ));
            }
        }

        let devices = AdapterConfig::try_from(args.device_list.trim())?;
        Ok(I2cConfiguration {
            socket_path: args.socket_path,
            socket_count: args.socket_count,
            devices,
        })
    }
}

fn main() {
    env_logger::init();

    if let Err(e) = I2cConfiguration::try_from(I2cArgs::parse()).and_then(start_backend) {
        error!("{e}");
        exit(1);
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use assert_matches::assert_matches;
    use vhost::vhost_user::Listener;

    use super::*;

    impl I2cArgs {
        fn from_args(path: &str, devices: &str, count: usize) -> I2cArgs {
            I2cArgs {
                socket_path: path.into(),
                socket_count: count,
                device_list: devices.to_string(),
            }
        }
    }

    #[test]
    fn test_parse_failure() {
        let socket_name = "vi2c.sock";
        let invalid_socket_name = " ./vi2c.sock";

        // Space in filenames
        let cmd_args = I2cArgs::from_args(invalid_socket_name, " 1:4", 1);
        // " ./vi2c.sock" will fail because " ." does not exist, while "." exists in
        // every UNIX directory.
        assert_matches!(
            I2cConfiguration::try_from(cmd_args).unwrap_err(),
            Error::PathParseFailure(p, msg) if p == Path::new(invalid_socket_name) && msg.starts_with("Parent directory `") && msg.ends_with("` does not exist.")
        );

        // Invalid client address
        let cmd_args = I2cArgs::from_args(socket_name, "1:4d", 5);
        assert_matches!(
            I2cConfiguration::try_from(cmd_args).unwrap_err(),
            Error::ParseFailure(e) if e == "4d".parse::<u16>().unwrap_err()
        );

        // Zero socket count
        let cmd_args = I2cArgs::from_args(socket_name, "1:4", 0);
        assert_matches!(
            I2cConfiguration::try_from(cmd_args).unwrap_err(),
            Error::SocketCountInvalid(0)
        );

        // Duplicate client address: 4
        let cmd_args = I2cArgs::from_args(socket_name, "1:4,2:32:21,5:4:23", 5);
        assert_matches!(
            I2cConfiguration::try_from(cmd_args).unwrap_err(),
            Error::ClientAddressDuplicate(4)
        );
    }

    #[test]
    fn test_parse_successful() {
        let socket_name = "vi2c.sock";

        // Whitespace prefix/suffix in device list argument
        let cmd_args = I2cArgs::from_args(socket_name, " 1:4 ", 1);
        let config = I2cConfiguration::try_from(cmd_args).unwrap();
        Listener::new(config.socket_path, true).unwrap();

        // Valid configuration
        let cmd_args = I2cArgs::from_args(socket_name, "1:4,2:32:21,5:5:23", 5);
        let config = I2cConfiguration::try_from(cmd_args).unwrap();

        let expected_config = I2cConfiguration {
            socket_count: 5,
            socket_path: socket_name.into(),
            devices: AdapterConfig::try_from("1:4,2:32:21,5:5:23").unwrap(),
        };

        assert_eq!(config, expected_config);
    }
}
