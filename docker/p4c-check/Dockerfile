# Keep the parser version fixed between reviewed dependency updates.
FROM p4lang/p4c:1.2.5.20

COPY --chmod=755 check.sh /usr/local/bin/p4c-check

WORKDIR /work
ENTRYPOINT ["/usr/local/bin/p4c-check"]
