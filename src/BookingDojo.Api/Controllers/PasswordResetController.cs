using BookingDojo.Api.Data;
using BookingDojo.Api.Models;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace BookingDojo.Api.Controllers;

[ApiController]
[Route("api/auth")]
public class PasswordResetController : ControllerBase
{
    private readonly BookingDojoDbContext _db;

    public PasswordResetController(BookingDojoDbContext db)
    {
        _db = db;
    }

    // In a real system this would send an email. For the workshop the token is returned directly
    // so students can observe and reuse it without a mail server.
    [HttpPost("forgot-password")]
    public async Task<IActionResult> ForgotPassword([FromBody] ForgotPasswordRequest request)
    {
        var user = await _db.Users.FirstOrDefaultAsync(u => u.Username == request.Username);
        if (user == null)
            return NotFound(new { message = "Username not found" });

        // Invalidate any existing unused tokens for this user
        var existing = await _db.PasswordResetTokens
            .Where(t => t.UserId == user.Id && t.UsedAt == null)
            .ToListAsync();
        foreach (var t in existing)
            t.UsedAt = DateTime.UtcNow;

        var token = new PasswordResetToken
        {
            UserId    = user.Id,
            Token     = Guid.NewGuid().ToString("N"),
            ExpiresAt = DateTime.UtcNow.AddHours(1)
        };
        _db.PasswordResetTokens.Add(token);
        await _db.SaveChangesAsync();

        // Workshop: return the token directly (production would email it)
        return Ok(new
        {
            message    = "Reset token issued (workshop: token returned in response, not emailed)",
            resetToken = token.Token,
            expiresAt  = token.ExpiresAt
        });
    }

    [HttpPost("reset-password")]
    public async Task<IActionResult> ResetPassword([FromBody] ResetPasswordRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.NewPassword) || request.NewPassword.Length < 8)
            return BadRequest(new { message = "New password must be at least 8 characters" });

        var now = DateTime.UtcNow;

        // Atomic update: only update if token is valid, unused, and not expired
        var tokenData = await _db.PasswordResetTokens
            .Where(t => t.Token == request.Token && t.UsedAt == null && t.ExpiresAt > now)
            .Select(t => new { t.Id, t.UserId })
            .FirstOrDefaultAsync();
    
        if (tokenData == null)
            return BadRequest(new { message = "Invalid or expired reset token" });
    
        // Update the token as used and set the password in a transaction
        using var tx = await _db.Database.BeginTransactionAsync();
    
        // Mark token as used
        await _db.PasswordResetTokens
            .Where(t => t.Id == tokenData.Id)
            .ExecuteUpdateAsync(setters => setters.SetProperty(t => t.UsedAt, t => DateTime.UtcNow));
    
        // Update the correct user's password
        await _db.Users
            .Where(u => u.Id == tokenData.UserId)
            .ExecuteUpdateAsync(setters => setters.SetProperty(
                u => u.PasswordHash,
                u => BCrypt.Net.BCrypt.HashPassword(request.NewPassword)
            ));
    
        await tx.CommitAsync();

        return Ok(new { message = "Password reset successfully" });
    }
}
