FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      texlive-luatex texlive-lang-japanese texlive-latex-recommended texlive-latex-extra \
      lmodern fonts-dejavu-core fonts-open-sans poppler-utils \
 && rm -rf /var/lib/apt/lists/*

# Adobe Source Han Sans, Japanese subset. LuaLaTeX runs offline as the caller.
WORKDIR /usr/local/share/fonts/source-han-sans
ARG SOURCE_HAN=https://raw.githubusercontent.com/adobe-fonts/source-han-sans/2.005R
ADD --chmod=0644 --checksum=sha256:40d1b760d1135539f6b6e0ee2b9f415de6d97576f7676840b06306c7c190c074 \
    $SOURCE_HAN/SubsetOTF/JP/SourceHanSansJP-Regular.otf ./
ADD --chmod=0644 --checksum=sha256:3a2722f94c97a53b172579a10ef8fc34b3fa8a6bb4f7947a2ec709ab647fb755 \
    $SOURCE_HAN/SubsetOTF/JP/SourceHanSansJP-Bold.otf ./
ADD --chmod=0644 --checksum=sha256:fcac737e761ec63dbfbdce11030a1780161920d80315edba9c8beff1c2bac5a2 \
    $SOURCE_HAN/LICENSE.txt ./

WORKDIR /work
ENV HOME=/tmp
