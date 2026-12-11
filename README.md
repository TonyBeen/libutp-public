# libutp

C11 uTP transport library. This repository contains the client library and its public dependencies.

```sh
git submodule update --init --recursive
cmake -S libutp -B build -DUTP_BUILD_EXAMPLES=OFF
cmake --build build
```

The NTRS server is not included. The `libevent` submodule contains the event-loop wrapper and libevent used by MoleSSH.
