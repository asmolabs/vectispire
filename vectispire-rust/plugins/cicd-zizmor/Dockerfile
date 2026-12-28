FROM ghcr.io/zizmorcore/zizmor@sha256:ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516 AS zizmor

FROM python:3.13-alpine@sha256:8451adc2cf05f2fb0c76ef80e3a9f9b6866b1d20137f6d39e9dc955c41cb7f56
COPY --from=zizmor /usr/local/bin/zizmor /usr/local/bin/zizmor
COPY run.py /usr/local/bin/vectispire-zizmor
RUN chmod 0755 /usr/local/bin/vectispire-zizmor
USER 1000:1000
ENTRYPOINT ["python3", "/usr/local/bin/vectispire-zizmor"]
