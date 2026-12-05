// SPDX-License-Identifier: Apache-2.0

package pqtransport

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// ValidateServiceAddress accepts a hostname or IP and an explicit TCP port.
func ValidateServiceAddress(address string) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil || ValidateServerName(host) != nil {
		return errors.New("expected a valid service hostname or IP and port")
	}
	value, err := strconv.ParseUint(port, 10, 16)
	if err != nil || value == 0 {
		return errors.New("invalid service TCP port")
	}
	return nil
}

// ValidateServerName checks a prospective DNS name or IP for TLS verification.
func ValidateServerName(name string) error {
	if ip, err := netip.ParseAddr(name); err == nil {
		if ip.Zone() != "" || ip.IsUnspecified() {
			return errors.New("invalid TLS server address")
		}
		return nil
	}
	if name == "" || len(name) > 253 {
		return errors.New("invalid TLS server name")
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("invalid TLS server name")
		}
		for _, c := range label {
			if c == '-' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
				continue
			}
			return errors.New("invalid TLS server name")
		}
	}
	return nil
}
