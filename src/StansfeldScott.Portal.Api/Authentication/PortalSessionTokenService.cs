using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.IdentityModel.Tokens;
using StansfeldScott.Portal.Domain.Contracts;

namespace StansfeldScott.Portal.Api.Authentication;

/// <summary>Issues short-lived API sessions after CRM username/password validation.</summary>
public sealed class PortalSessionTokenService(IConfiguration configuration)
{
    public const string Scheme = "PortalSession";
    public const string Issuer = "stansfeld-scott-portal";
    public const string Audience = "stansfeld-scott-portal-api";
    public const string ContactIdClaim = "portal_contact_id";
    public const string SessionClaim = "portal_session";
    private static readonly TimeSpan Lifetime = TimeSpan.FromHours(8);

    private byte[]? SigningKey
    {
        get
        {
            var value = configuration["PortalAuth:SigningKey"];
            return string.IsNullOrWhiteSpace(value) ? null : Encoding.UTF8.GetBytes(value);
        }
    }

    public bool IsConfigured => SigningKey is { Length: >= 32 };

    public (string Token, DateTime ExpiresAtUtc) Create(PortalSignInResult user)
    {
        var key = SigningKey;
        if (key is not { Length: >= 32 })
            throw new InvalidOperationException("PortalAuth:SigningKey must contain at least 32 UTF-8 bytes.");

        var now = DateTime.UtcNow;
        var expires = now.Add(Lifetime);
        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, user.ContactId.ToString()),
            new(ContactIdClaim, user.ContactId.ToString()),
            new(SessionClaim, "true"),
            new(ClaimTypes.Name, user.FullName),
        };
        if (user.AccountId is Guid accountId)
            claims.Add(new Claim("portal_account_id", accountId.ToString()));
        if (!string.IsNullOrWhiteSpace(user.AccountName))
            claims.Add(new Claim("portal_account_name", user.AccountName));

        var jwt = new JwtSecurityToken(
            issuer: Issuer,
            audience: Audience,
            claims: claims,
            notBefore: now,
            expires: expires,
            signingCredentials: new SigningCredentials(new SymmetricSecurityKey(key), SecurityAlgorithms.HmacSha256));

        return (new JwtSecurityTokenHandler().WriteToken(jwt), expires);
    }
}
