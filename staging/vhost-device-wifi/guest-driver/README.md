<!-- SPDX-License-Identifier: GPL-2.0+ -->
<!-- Copyright 2026 Panasonic Automotive Systems Co., Ltd. -->
<!-- Author: Manos Pitsidianakis <manos.pitsidianakis@linaro.org> -->
# `virtio-wifi` Linux kernel guest driver

Requires a device backend (e.g. `vhost-device-wifi`).

## Building

```shell
make
```

This will try to figure out the kernel headers using `uname -r`.

To specify the directory use `KDIR` variable:

```shell
make KDIR="/lib/modules/`uname -r`/build"
```

## Use with `vhost-device-wifi` and QEMU:

> [!WARNING]
> The physical wifi device must only be managed the device backend.
> If you use network management daemons such as `NetworkManager` make sure to disable their management with e.g. `nmcli device set phy0 managed no` (where `phy0` is the device to forward)

First, run the device backend:

```shell
vhost-device-wifi --socket-path /tmp/wifi.sock phy0
```

Where:

- `--socket-path /tmp/wifi.sock` the device backend socket that will be created
- `phy0` the physical wifi device that will be forwarded to the guest.

Then, launch QEMU with these additional arguments:

```shell
qemu-system-aarch64 \
   -m 8192 \
  -object memory-backend-memfd,id=mem,size=8G,share=on \
  -chardev socket,path=/tmp/wifi.sock,id=wifi \
  -device vhost-user-test-device,chardev=wifi,id=wifi,virtio-id=10,num_vqs=4,vq_size=1024,config_size=24 \
  ... other args
```

Where:

- `-object memory-backend-memfd,` is necessary for use of `vhost-user` devices in QEMU.
- `-chardev socket,path=/tmp/wifi.sock,id=wifi` is the socket that `vhost-device-wifi` created.
- `-device vhost-user-test-device,chardev=wifi,id=wifi,virtio-id=10,num_vqs=4,vq_size=1024,config_size=24` is device declaration.
  Because we are using the generic `vhost-user-test-device` instead of a hard-coded `vhost-user-wifi` device, we need to manually specify the `virtio-id`, `num_vqs`, `vq_size` and `config_size` parameters. Please double-check they match what the device backend and device frontend (driver) expect.


## Use inside the guest


Load the module inside the guest:

```sh
modprobe ./virtio-wifi.ko
```

A litmus test is performing a scan with `iw`:

1. Discover device name (e.g. `phy0`):
   ```sh
   $ iw dev
   phy#0
           Interface wlan0
                   ....
   ```
   In this example output, there is already an interface.
   If the interface is missing, you can add one with `iw` for example: `iw phy phy0 interface add wlan0 type station`
2. Activate interface:
   ```shell
   ip link set dev wlan0 up
   ```
3. Perform scan:
   ```shell
   iw dev wlan0 scan
   ```

From inside the guest, after loading the kernel module, you can configure the interface with regular tools such as `NetworkManager` or `iw` and `wpa_supplicant`:

```shell
$ iw phy phy0 interface add wlan0 type station
$ cat wpa_supplicant.conf
ctrl_interface=/var/run/wpa_supplicant
update_config=1

network={
	ssid="SSID NAME"
	psk="SSID PASSWORD"
	key_mgmt=WPA-PSK
	proto=WPA2
}
$ wpa_supplicant -Dnl80211 -iwlan0 -c wpa_supplicant.conf &
```

You may need to add address/route manually:

```shell
ip addr add 192.168.1.153/24 dev wlan0
ip route add default via 192.168.1.1 dev wlan0
```
