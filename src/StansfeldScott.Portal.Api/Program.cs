using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using Microsoft.Identity.Web;
using System.Text;
using StansfeldScott.Portal.Api.Authentication;
using StansfeldScott.Portal.Common.Middleware;
using StansfeldScott.Portal.Infrastructure.Data;
using StansfeldScott.Portal.Infrastructure.ExternalClients;

var builder = WebApplication.CreateBuilder(args);


var azureAd = builder.Configuration.GetSection("AzureAd");
var entraInstance = azureAd["Instance"];
var entraConfigured = IsConfiguredValue(azureAd["TenantId"])
    && IsConfiguredValue(azureAd["ClientId"])
    && IsConfiguredValue(azureAd["Audience"])
    && Uri.TryCreate(entraInstance, UriKind.Absolute, out var authorityUri)
    && authorityUri is not null
    && !authorityUri.Host.Contains('<');

var authentication = builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme);
if (entraConfigured)
{
    authentication.AddMicrosoftIdentityWebApi(azureAd);
}
else if (builder.Environment.IsDevelopment())
{
    // Entra is optional for local onboarding work; CRM portal sessions still
    // require the development signing key configured in appsettings.Development.json.
}
else
{
    throw new InvalidOperationException("Valid AzureAd tenant, client, audience, and authority settings are required outside Development.");
}

var portalSigningKey = builder.Configuration["PortalAuth:SigningKey"];
var portalSessionConfigured = !string.IsNullOrWhiteSpace(portalSigningKey)
    && Encoding.UTF8.GetByteCount(portalSigningKey) >= 32;
if (portalSessionConfigured)
{
    authentication.AddJwtBearer(PortalSessionTokenService.Scheme, options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = PortalSessionTokenService.Issuer,
            ValidateAudience = true,
            ValidAudience = PortalSessionTokenService.Audience,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(portalSigningKey!)),
            ValidateLifetime = true,
            ClockSkew = TimeSpan.FromMinutes(1),
        };
    });
}
builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("ApiScope", policy =>
    {
        policy.AddAuthenticationSchemes(JwtBearerDefaults.AuthenticationScheme);
        if (portalSessionConfigured)
            policy.AddAuthenticationSchemes(PortalSessionTokenService.Scheme);
        policy.RequireAuthenticatedUser();
        policy.RequireAssertion(context =>
            context.User.HasClaim(PortalSessionTokenService.SessionClaim, "true")
            || context.User.FindAll("scp")
                .Concat(context.User.FindAll("http://schemas.microsoft.com/identity/claims/scope"))
                .SelectMany(claim => claim.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries))
                .Contains("access_as_user", StringComparer.Ordinal));
    });
    options.FallbackPolicy = options.GetPolicy("ApiScope");
});


const string AngularCorsPolicy = "AngularClient";
var allowedOrigins = builder.Configuration.GetSection("AllowedOrigins").Get<string[]>() ?? Array.Empty<string>();
if (builder.Environment.IsProduction())
{
    allowedOrigins = allowedOrigins
        .Append("https://portal.stansfeldscott.com")
        .Distinct(StringComparer.OrdinalIgnoreCase)
        .ToArray();
}

builder.Services.AddCors(options =>
{
    options.AddPolicy(AngularCorsPolicy, policy =>
    {
        policy.WithOrigins(allowedOrigins)
              .AllowAnyHeader()
              .AllowAnyMethod();
    });
});


builder.Services.AddDbContext<AppDbContext>(options =>
    options.UseSqlServer(builder.Configuration.GetConnectionString("DefaultConnection")));


builder.Services.AddScoped<DataverseOnboardingService>();
builder.Services.AddScoped<DataverseInvitationValidationService>();
builder.Services.AddScoped<DataverseRegistrationDataService>();
builder.Services.AddScoped<DataversePortalSignInService>();
builder.Services.AddScoped<DataversePortalProfileService>();
builder.Services.AddSingleton<PortalSessionTokenService>();
builder.Services.AddHttpClient();



builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

var app = builder.Build();

if (!entraConfigured)
    app.Logger.LogWarning("Entra authentication is not configured. Running in Development with public routes only.");

app.UseMiddleware<GlobalExceptionMiddleware>();

if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

app.UseHttpsRedirection();
app.UseCors(AngularCorsPolicy);
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();

app.Run();

static bool IsConfiguredValue(string? value) =>
    !string.IsNullOrWhiteSpace(value) && !value.StartsWith("<", StringComparison.Ordinal);
