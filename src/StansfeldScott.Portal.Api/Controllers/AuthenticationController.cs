using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using StansfeldScott.Portal.Api.Authentication;
using StansfeldScott.Portal.Common.Models;
using StansfeldScott.Portal.Domain.Contracts;
using StansfeldScott.Portal.Infrastructure.ExternalClients;

namespace StansfeldScott.Portal.Api.Controllers;

[ApiController]
[Route("api/auth")]
[Authorize(Policy = "ApiScope")]
public sealed class AuthenticationController(
    DataversePortalSignInService signIn,
    DataversePortalProfileService profiles,
    PortalSessionTokenService sessionTokens) : ControllerBase
{
    [HttpGet("me")]
    [ProducesResponseType(typeof(ApiResponse<PortalSignInResult>), StatusCodes.Status200OK)]
    public async Task<ActionResult<ApiResponse<PortalSignInResult>>> Me(CancellationToken cancellationToken)
    {
        if (User.HasClaim(PortalSessionTokenService.SessionClaim, "true")
            && Guid.TryParse(User.FindFirst(PortalSessionTokenService.ContactIdClaim)?.Value, out var contactId))
        {
            var profile = await profiles.GetAsync(contactId, cancellationToken);
            return profile is null
                ? Forbid()
                : Ok(ApiResponse<PortalSignInResult>.Ok(new PortalSignInResult(
                    contactId, profile.User.FullName, profile.Account?.AccountId, profile.Account?.Name),
                    "Signed-in portal user loaded."));
        }

        var email = GetEmail(User);
        if (string.IsNullOrWhiteSpace(email))
            return Unauthorized(ApiResponse<object>.Fail("The Entra access token must include the signed-in user's email claim."));

        var user = await signIn.GetPortalUserByEmailAsync(email, cancellationToken);
        return user is null
            ? Forbid()
            : Ok(ApiResponse<PortalSignInResult>.Ok(user, "Signed-in portal user loaded."));
    }

    [AllowAnonymous]
    [HttpPost("sign-in")]
    [ProducesResponseType(typeof(ApiResponse<PortalSignInSession>), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ApiResponse<object>), StatusCodes.Status401Unauthorized)]
    public async Task<ActionResult<ApiResponse<PortalSignInSession>>> SignIn(
        [FromBody] PortalSignInRequest request,
        CancellationToken cancellationToken)
    {
        if (!sessionTokens.IsConfigured)
            return StatusCode(StatusCodes.Status503ServiceUnavailable,
                ApiResponse<object>.Fail("CRM sign-in is not configured on this API. Set PortalAuth:SigningKey."));

        var user = await signIn.AuthenticateAsync(request.Username, request.Password, cancellationToken);
        if (user is null)
            return Unauthorized(ApiResponse<object>.Fail("Invalid username or password."));

        var issued = sessionTokens.Create(user);
        return Ok(ApiResponse<PortalSignInSession>.Ok(
            new PortalSignInSession(issued.Token, issued.ExpiresAtUtc, user), "Sign-in successful."));
    }

    [HttpGet("workspace-access/{contactId:guid}")]
    [ProducesResponseType(typeof(ApiResponse<bool>), StatusCodes.Status200OK)]
    public async Task<ActionResult<ApiResponse<bool>>> CheckWorkspaceAccess(Guid contactId, CancellationToken cancellationToken)
    {
        if (!await signIn.IsCurrentUserContactAsync(User, contactId, cancellationToken))
            return Forbid();

        var canAccess = await signIn.CanAccessWorkspaceAsync(contactId, cancellationToken);
        return Ok(ApiResponse<bool>.Ok(canAccess,
            canAccess ? "Account is approved for workspace access." : "Account approval is required for workspace access."));
    }

    private static string? GetEmail(System.Security.Claims.ClaimsPrincipal user) =>
        user.FindFirst("email")?.Value
        ?? user.FindFirst("emails")?.Value
        ?? user.FindFirst(System.Security.Claims.ClaimTypes.Email)?.Value
        ?? user.FindFirst("preferred_username")?.Value;
}

public sealed record PortalSignInSession(string AccessToken, DateTime ExpiresAtUtc, PortalSignInResult User);
