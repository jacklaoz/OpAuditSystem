//go:build !linux

package main

import "op-audit/internal/sensor"

func newPlatformSensor(opts sensor.Options) sensor.HostSensor {
	return sensor.NewHostSensor(opts)
}
