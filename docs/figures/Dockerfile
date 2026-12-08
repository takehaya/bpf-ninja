FROM debian:bookworm-slim@sha256:7ff6ba31527b9e336162fa061746c366c4b2032f4d2cff2078bea43f78efe3f8

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      texlive-luatex texlive-lang-japanese texlive-latex-recommended texlive-latex-extra \
      lmodern fonts-ipaexfont poppler-utils \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /work
ENV HOME=/tmp
