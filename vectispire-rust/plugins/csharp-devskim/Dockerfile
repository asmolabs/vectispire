FROM mcr.microsoft.com/dotnet/sdk:10.0-alpine
RUN dotnet tool install --tool-path /opt/devskim Microsoft.CST.DevSkim.CLI
ENV DOTNET_NOLOGO=true \
    DOTNET_CLI_TELEMETRY_OPTOUT=true
USER 1000:1000
ENTRYPOINT ["/opt/devskim/devskim"]
