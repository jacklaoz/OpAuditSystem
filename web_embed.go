package main

import "embed"

//go:embed all:web/dist
var embeddedWebFS embed.FS
