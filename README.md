# burper

Standalone activation agent for Burp Suite Desktop. It configures the Burp user preferences for a clean startup and supplies Professional edition branding. The dotfiles setup compiles this checkout and attaches it to the official Burp Suite Desktop JAR with `-javaagent`.

## Build

```sh
mkdir -p out
javac \
    --add-exports java.base/jdk.internal.org.objectweb.asm=ALL-UNNAMED \
    --add-exports java.base/jdk.internal.org.objectweb.asm.tree=ALL-UNNAMED \
    -d out \
    ActivationAgent.java
```
