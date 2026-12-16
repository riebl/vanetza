Title: Building for QNX OS 8.0

# Building Vanetza for QNX OS 8.0

This document describes cross-compiling Vanetza for QNX OS 8.0 on x86_64 or aarch64le.
Our *QNX build* workflow (`.github/workflows/qnx.yml`) runs the same steps.

## QNX SDP

Install the QNX SDP 8.0 with the QNX Software Center (SDP 8.0.2 or later on Ubuntu 24.04) and set up its environment:

    :::shell
    source ~/qnx800/qnxsdp-env.sh

The SDP includes OpenSSL, which Vanetza uses for its security features.

## Boost

Vanetza needs Boost 1.70 or later, which is not part of the SDP.
Build it with Boost's *qcc* toolset, and use `architecture=arm` instead of `architecture=x86` for aarch64le:

    :::shell
    cd boost_1_83_0
    ./bootstrap.sh --with-libraries=date_time
    ./b2 --prefix=$HOME/vanetza-deps toolset=qcc target-os=qnxnto architecture=x86 address-model=64 link=static install

## Compile Vanetza

We assume you have a copy of the Vanetza repository in your home directory at `$HOME`.
Use `Toolchain-QNX-aarch64le.cmake` for aarch64le:

    :::shell
    mkdir vanetza/vanetza-build
    cd vanetza/vanetza-build
    cmake .. \
        -DCMAKE_TOOLCHAIN_FILE=../cmake/Toolchain-QNX-x86_64.cmake \
        -DCMAKE_FIND_ROOT_PATH=$HOME/vanetza-deps \
        -DBUILD_TESTS=ON
    make

The unit tests in `tests` need a QNX target to run.
