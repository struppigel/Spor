using System.Text.RegularExpressions;

namespace Spor
{
    /// <summary>
    /// Secrets that would otherwise reach the log verbatim from what Spor quotes (PowerShell history, command lines, task arguments,
    /// downloads): a password in a URL ("postgresql://postgres:secret@localhost/db", "https://user:token@example.com/repo.git").
    /// Every line goes through Redact when the log is written; the user name stays, the password is replaced.
    /// </summary>
    static class Secrets
    {
        /// <summary>What a hidden password is shown as.</summary>
        public const string Hidden = "***";

        /// <summary>
        /// A URL's user:password@ part: a scheme, "//", a user name and a password without spaces, quotes, "/" or "@", then "@". The password
        /// is up to the last "@" before the host, so one containing "@" (unencoded) is hidden whole.
        /// </summary>
        static readonly Regex UrlPassword = new Regex(
            @"(?<pre>\b[a-z][a-z0-9+.\-]{1,20}://[^\s:/@'""`]{1,200}:)(?<pw>[^\s/'""`]{1,300})@(?=[^\s@/'""`]{1,300}(?:[/:?#'""`\s]|$))",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        /// <summary>(pure) The line with every URL password replaced by Hidden; the line itself when it has none.</summary>
        public static string Redact(string line)
        {
            if (string.IsNullOrEmpty(line) || line.IndexOf("://", System.StringComparison.Ordinal) < 0 || line.IndexOf('@') < 0) return line;
            return UrlPassword.Replace(line, m => m.Groups["pre"].Value + Hidden + "@");
        }
    }
}
