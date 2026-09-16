<!-- // SPDX-License-Identifier: Apache-2.0 or BSD-3-Clause -->
<!-- Copyright 2026 Panasonic Automotive Systems Co., Ltd. -->
<!-- Author: Manos Pitsidianakis <manos.pitsidianakis@linaro.org> -->
# vhost-device-wifi - WIFI device

## Description

Since the daemon controls the WiFi hardware through `netlink`, it must have `CAP_NET_ADMIN` capability in the network's namespace. (`GENL_UNS_ADMIN_PERM`).

For usage instructions see [guest-driver/README.md](guest-driver/README.md).

## License

This project is licensed under either of

- [Apache License](http://www.apache.org/licenses/LICENSE-2.0), Version 2.0
- [BSD-3-Clause License](https://opensource.org/licenses/BSD-3-Clause)
