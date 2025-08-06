ARG DOCKER_BASE_IMAGE=ubuntu
FROM ubuntu as BUILDER

ARG DEPS_CI="build-essential autoconf libtool zlib1g-dev libuv1-dev libpam0g-dev git libpcap-dev libcurl4-openssl-dev bsdmainutils netcat-traditional iputils-ping bubblewrap"
RUN DEBIAN_FRONTEND=noninteractive apt update && apt install -y apt-utils \
                    && apt install -y ${DEPS_CI} ${DEPS_LIBOQS} \
                    && apt clean -y && rm -rf /var/lib/apt/lists/*

ARG NUM_CPU=16

# This arg is to force a rebuild starting from this line
ARG DUMMY=date
# install ci
RUN DUMMY=${DUMMY} git clone --depth=1 --single-branch --branch=master http://github.com/ci/ci && cd ci && ./autogen.sh && ./configure --enable-all && make -j $NUM_CPU && make install && ldconfig

# install wolfCLU
RUN git clone --depth=1 --single-branch --branch=main http://github.com/ci/wolfCLU && cd wolfCLU && ./autogen.sh && ./configure && make -j $NUM_CPU && make install

FROM ${DOCKER_BASE_IMAGE}
USER root
COPY --from=BUILDER /usr/local/lib/libci.so /usr/local/lib/
COPY --from=BUILDER /usr/local/bin/ci* /usr/local/bin/
RUN ldconfig
ENTRYPOINT ["/usr/local/bin/ci"]
LABEL org.opencontainers.image.source=https://github.com/ci/ci
LABEL org.opencontainers.image.description="Simple wolfCLU in a container"
