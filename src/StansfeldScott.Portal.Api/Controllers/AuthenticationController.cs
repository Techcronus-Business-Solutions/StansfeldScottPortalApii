using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using StansfeldScott.Portal.Common.Models;
using StansfeldScott.Portal.Domain.Contracts;
using StansfeldScott.Portal.Infrastructure.ExternalClients;

namespace StansfeldScott.Portal.Api.Controllers;

[ApiController]
[Route("api/auth")]
[Authorize(Policy = "ApiScope")]
public sealed class AuthenticationController(DataversePortalSignInService signIn) : ControllerBase
{
    [HttpGet("me")]
    [ProducesResponseType(typeof(ApiResponse<PortalSignInResult>), StatusCodes.Status200OK)]
    public async Task<ActionResult<ApiResponse<PortalSignInResult>>> Me(CancellationToken cancellationToken)
    {
        var email = GetEmail(User);
        if (string.IsNullOrWhiteSpace(email))
            return Unauthorized(ApiResponse<object>.Fail("The Entra access token must include the signed-in user's email claim."));

        var user = await signIn.GetPortalUserByEmailAsync(email, cancellationToken);
        return user is null
            ? Forbid()
            : Ok(ApiResponse<PortalSignInResult>.Ok(user, "Signed-in portal user loaded."));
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
