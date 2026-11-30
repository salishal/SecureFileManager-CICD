# Build stage
FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src
COPY SecureFileManager.csproj ./
RUN dotnet restore SecureFileManager.csproj
COPY . .
RUN dotnet publish SecureFileManager.csproj -c Release -o /out --no-restore

# Runtime stage
FROM mcr.microsoft.com/dotnet/runtime:8.0 AS runtime
WORKDIR /app
COPY --from=build /out/ ./
RUN useradd --create-home --uid 10001 appuser \
    && mkdir -p /app/workspace \
    && chown -R appuser:appuser /app
USER appuser
ENTRYPOINT ["dotnet", "SecureFileManager.dll"]
