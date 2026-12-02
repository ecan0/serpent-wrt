// SPDX-License-Identifier: GPL-2.0

package sensor

import (
	"context"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// watchLinks returns a channel that receives a value after each rtnetlink
// link message (a device was added, removed, or changed). The content of the
// message is not needed: the sensor checks all devices again.
func watchLinks(ctx context.Context) (<-chan struct{}, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: unix.RTMGRP_LINK}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	// os.File uses the runtime poller for a non-blocking fd, so Close stops Read.
	f := os.NewFile(uintptr(fd), "rtnetlink")
	ch := make(chan struct{}, 1)
	go func() {
		<-ctx.Done()
		f.Close()
	}()
	go func() {
		buf := make([]byte, 16*1024)
		for {
			_, err := f.Read(buf)
			switch {
			case ctx.Err() != nil:
				return
			case err != nil && !errors.Is(err, unix.ENOBUFS):
				// The periodic check still runs without link events.
				return
			}
			// ENOBUFS means lost messages: a check of all devices covers them.
			select {
			case ch <- struct{}{}:
			default:
			}
		}
	}()
	return ch, nil
}
