using System.Net;
using System.Net.Sockets;
public static class UrlSanitizer
{
    private static readonly HashSet<string> AllowedSchemes = new(StringComparer.OrdinalIgnoreCase)
    {
        "https"
    };

    // RFC 1918 + loopback + link-local + cloud metadata
    private static readonly (IPAddress Network, int PrefixLength)[] BlockedRanges =
    [
        (IPAddress.Parse("127.0.0.0"),   8),   // loopback
        (IPAddress.Parse("10.0.0.0"),    8),   // RFC 1918
        (IPAddress.Parse("172.16.0.0"),  12),  // RFC 1918
        (IPAddress.Parse("192.168.0.0"), 16),  // RFC 1918
        (IPAddress.Parse("169.254.0.0"), 16),  // link-local / AWS metadata
        (IPAddress.Parse("100.64.0.0"),  10),  // shared address space
        (IPAddress.Parse("::1"),         128), // IPv6 loopback
        (IPAddress.Parse("fc00::"),      7),   // IPv6 unique local
        (IPAddress.Parse("fe80::"),      10),  // IPv6 link-local
    ];

    public record SanitizeResult(bool IsValid, string? Error = null);

    public static SanitizeResult Sanitize(string? rawUrl)
    {
        // ── 1. Null / empty ────────────────────────────────────────────────
        if (string.IsNullOrWhiteSpace(rawUrl))
            return new(false, "URL must not be empty");

        // ── 2. Parse ───────────────────────────────────────────────────────
        if (!Uri.TryCreate(rawUrl.Trim(), UriKind.Absolute, out var uri))
            return new(false, "Invalid URL format");

        // ── 3. Scheme allowlist ────────────────────────────────────────────
        if (!AllowedSchemes.Contains(uri.Scheme))
            return new(false, $"Scheme '{uri.Scheme}' is not allowed");

        // ── 4. No embedded credentials ────────────────────────────────────
        if (!string.IsNullOrEmpty(uri.UserInfo))
            return new(false, "Embedded credentials are not allowed");

        // ── 5. Explicit host present ───────────────────────────────────────
        if (string.IsNullOrWhiteSpace(uri.Host))
            return new(false, "URL must contain a host");

        // ── 6. Resolve host → IPs (blocks DNS rebinding at call-time) ─────
        IPAddress[] addresses;
        try
        {
            addresses = Dns.GetHostAddresses(uri.Host);
        }
        catch (SocketException)
        {
            return new(false, "Host could not be resolved");
        }

        if (addresses.Length == 0)
            return new(false, "Host resolved to no addresses");

        foreach (var ip in addresses)
        {
            // Normalise IPv4-mapped IPv6 (::ffff:192.168.x.x) to plain IPv4
            var normalised = ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;

            if (IsBlockedIp(normalised))
                return new(false, $"Resolved IP {normalised} is in a blocked range");
        }

        return new(true);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static bool IsBlockedIp(IPAddress ip)
    {
        foreach (var (network, prefix) in BlockedRanges)
        {
            // Only compare same address families
            if (ip.AddressFamily != network.AddressFamily)
                continue;

            if (IsInCidr(ip, network, prefix))
                return true;
        }
        return false;
    }

    private static bool IsInCidr(IPAddress ip, IPAddress network, int prefixLength)
    {
        var ipBytes      = ip.GetAddressBytes();
        var networkBytes = network.GetAddressBytes();

        int fullBytes  = prefixLength / 8;
        int remainder  = prefixLength % 8;

        for (int i = 0; i < fullBytes; i++)
            if (ipBytes[i] != networkBytes[i]) return false;

        if (remainder == 0) return true;

        byte mask = (byte)(0xFF << (8 - remainder));
        return (ipBytes[fullBytes] & mask) == (networkBytes[fullBytes] & mask);
    }
}