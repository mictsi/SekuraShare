FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

COPY global.json ./
COPY ["SekuraShare/SekuraShare.csproj", "SekuraShare/packages.lock.json", "SekuraShare/"]
RUN dotnet restore --locked-mode "SekuraShare/SekuraShare.csproj"

COPY SekuraShare/ SekuraShare/
WORKDIR "/src/SekuraShare"
RUN dotnet publish "SekuraShare.csproj" --no-restore -c Release -o /app/publish /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS final
WORKDIR /app

ENV ASPNETCORE_URLS=http://+:8080 \
	ASPNETCORE_ENVIRONMENT=Production \
	Application__EnableHttpsRedirection=false \
	Application__PathBase=/ \
	Application__TimeZoneId=UTC \
	Application__AuthenticationSessionTimeoutMinutes=60 \
	Application__AuthenticationSlidingExpiration=true \
	Kestrel__Endpoints__Http__Url=http://+:8080 \
	Storage__Backend=sqlite \
	DataProtection__KeyRingPath=/app/keys \
	SqliteStorage__ConnectionString="Data Source=/app/data/sekurashare.db" \
	SqliteStorage__ApplyMigrationsOnStartup=true \
	SqlServerStorage__ConnectionString= \
	SqlServerStorage__ApplyMigrationsOnStartup=true \
	PostgresqlStorage__ConnectionString= \
	PostgresqlStorage__ApplyMigrationsOnStartup=true \
	AdminAuth__Username=admin \
	AdminAuth__PasswordHash= \
	LoginThrottle__FailedAttemptLimit=5 \
	LoginThrottle__PauseMinutes=15 \
	LoginThrottle__FailureWindowMinutes=60 \
	ForwardedHeaders__Enabled=false \
	OidcAuth__LocalLoginFallback=LoopbackOnly \
	OidcAuth__Enabled=false \
	OidcAuth__Authority= \
	OidcAuth__ClientId= \
	OidcAuth__ClientSecret= \
	OidcAuth__CallbackPath=/signin-oidc \
	OidcAuth__SignedOutCallbackPath=/signout-callback-oidc \
	OidcAuth__RequireHttpsMetadata=true \
	OidcAuth__Scopes__0=openid \
	OidcAuth__Scopes__1=profile \
	OidcAuth__Scopes__2=email \
	Encryption__Passphrase= \
	Share__DefaultExpiryHours=4 \
	Share__CleanupIntervalSeconds=60 \
	Logging__LogLevel__Default=Information \
	Logging__LogLevel__Microsoft__AspNetCore=Warning \
	AllowedHosts=*
EXPOSE 8080

COPY --from=build /app/publish .
RUN install -d -m 0700 -o app -g app /app/data /app/keys
USER app
ENTRYPOINT ["dotnet", "SekuraShare.dll"]
