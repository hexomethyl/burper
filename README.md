# burper

Standalone activation agent for Burp Suite Desktop. It configures the Burp user preferences for a clean startup and supplies Professional edition branding. The dotfiles setup compiles this checkout and attaches it to the official Burp Suite Desktop JAR with `-javaagent`.

## Build

Requires JDK 25.

```sh
mkdir -p out
javac -d out ActivationAgent.java
```
