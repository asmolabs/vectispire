FROM eclipse-temurin:21-jre-alpine@sha256:5d7689f47d670aca766b9503a70bccc2d73b4eb9221ae8f714ae958313c4ce70
ARG PMD_VERSION=7.30.0
RUN apk add --no-cache curl unzip python3 \
    && curl -fsSL "https://github.com/pmd/pmd/releases/download/pmd_releases%2F${PMD_VERSION}/pmd-dist-${PMD_VERSION}-bin.zip" -o /tmp/pmd.zip \
    && unzip -q /tmp/pmd.zip -d /opt \
    && ln -s "/opt/pmd-bin-${PMD_VERSION}/bin/pmd" /usr/local/bin/pmd \
    && rm -f /tmp/pmd.zip \
    && apk del curl unzip
COPY run.py /usr/local/bin/vectispire-java-pmd
RUN chmod 0755 /usr/local/bin/vectispire-java-pmd
USER 1000:1000
ENTRYPOINT ["python3", "/usr/local/bin/vectispire-java-pmd"]
