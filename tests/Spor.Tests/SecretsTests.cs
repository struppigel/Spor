using Xunit;

namespace Spor.Tests
{
    /// <summary>A password in a URL never reaches the log (a pg_dump sync command in the PowerShell history printed one).</summary>
    public class SecretsTests
    {
        [Theory]
        [InlineData(@"& pg_dump.exe -f $dump ""postgresql://postgres:s3cr3t-Pw@localhost:5432/fenrishub""",
                    @"& pg_dump.exe -f $dump ""postgresql://postgres:***@localhost:5432/fenrishub""")]
        [InlineData("git clone https://anna:ghp_abc123@example.com/repo.git", "git clone https://anna:***@example.com/repo.git")]
        [InlineData("x ftp://anna:p@ss@example.com/f y", "x ftp://anna:***@example.com/f y")]                 // an "@" in the password
        [InlineData("mysql://root:pw@db and https://a:b@example.com", "mysql://root:***@db and https://a:***@example.com")]
        public void APasswordIsHidden(string line, string shown) => Assert.Equal(shown, Secrets.Redact(line));

        [Theory]
        [InlineData("https://example.com:8443/path")]                  // a port
        [InlineData("https://example.com/user@example.org")]           // "@" in the path
        [InlineData("mailto:anna@example.com")]
        [InlineData("ssh pollen@reachy-mini.local")]
        [InlineData(@"C:\Users\anna\a@b.txt")]
        [InlineData("")]
        [InlineData(null)]
        public void NothingElseChanges(string line) => Assert.Equal(line, Secrets.Redact(line));
    }
}
