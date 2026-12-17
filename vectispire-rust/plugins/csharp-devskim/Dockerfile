FROM mcr.microsoft.com/dotnet/sdk:10.0-alpine@sha256:044eb0d119adb0b9f8a2a9ad039742d61aa70ff17a8e9d67648464250da0193e
RUN dotnet tool install --tool-path /opt/devskim Microsoft.CST.DevSkim.CLI
ENV DOTNET_NOLOGO=true \
    DOTNET_CLI_TELEMETRY_OPTOUT=true
USER 1000:1000
ENTRYPOINT ["/opt/devskim/devskim"]
