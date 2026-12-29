# burper

Standalone activation agent for Burp Suite Desktop. It configures the Burp user preferences for a clean startup and supplies Professional edition branding. The `install.sh` script compiles this checkout and attaches it to the official Burp Suite Desktop JAR with `-javaagent`.

## Install

Requires JDK 25, `curl` and `jq`.

```sh
./install.sh
```

The script downloads the latest Burp Suite Desktop JAR from PortSwigger, verifies its SHA-256 checksum, builds the activation agent, and installs everything under `~/apps/burp-<version>/`. It links a launcher at `~/.local/bin/burp`.

## Build

Requires JDK 25.

```sh
mkdir -p out
javac -d out ActivationAgent.java
```
