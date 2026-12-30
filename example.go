// Package slowcooker holds the example config, so the command can write it.
package slowcooker

import _ "embed"

//go:embed slow_cooker.toml
var ExampleTOML []byte
