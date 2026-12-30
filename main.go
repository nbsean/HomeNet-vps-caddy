// SPDX-License-Identifier: Apache-2.0
// Standard xcaddy v0.4.7 entry point with the pinned forward_proxy module.
package main

import (
	caddycmd "github.com/caddyserver/caddy/v2/cmd"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
	_ "github.com/caddyserver/forwardproxy"
)

func main() { caddycmd.Main() }
