# This Dockerfile is used in conjunction with the docker-OpenWrt.yml GitHub Action.
ARG DOCKER_BASE_CONTAINER=openwrt/rootfs:x86-64-snapshot
FROM $DOCKER_BASE_CONTAINER

RUN mkdir -p /var/lock # Fix for parent container
COPY libci.so /tmp/libci.so
RUN export LIBCI=$(ls /usr/lib/libci.so.* -1); \
                      rm ${LIBCI} && ln -s /tmp/libci.so ${LIBCI}
# for debugging purposes to make sure the correct library is tested
RUN ls -Ll /usr/lib/libci* && ldd /lib/libustream-ssl.so | grep ci
COPY runTests.sh /tmp/.
RUN /tmp/runTests.sh
