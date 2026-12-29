using System.Threading.Channels;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace Dtls.Core.Tests;

// A browser without a window, with a profile of its own, that opens one page. The page posts what it has to say, and
// gets the test's answer back.
internal sealed class Browser : IAsyncDisposable
{
    private readonly WebApplication _server;
    private readonly ChannelReader<BrowserPost> _posts;
    private readonly DirectoryInfo _profile;
    private readonly PeerProcess _process;

    private Browser(
        WebApplication server,
        ChannelReader<BrowserPost> posts,
        DirectoryInfo profile,
        PeerProcess process
    )
    {
        _server = server;
        _posts = posts;
        _profile = profile;
        _process = process;
    }

    public static async Task<Browser> StartAsync(
        TestLog log,
        string name,
        string page,
        CancellationToken token
    )
    {
        string? program = Find(name);
        if (program is null)
        {
            Assert.Inconclusive($"{name} is not installed.");
        }

        DirectoryInfo profile = Directory.CreateTempSubdirectory("dtls-browser");

        // Sound plays without a click, because the page sends a tone.
        string arguments =
            "--headless=new --no-first-run --no-default-browser-check --disable-gpu --use-mock-keychain "
            + $"--autoplay-policy=no-user-gesture-required --user-data-dir=\"{profile.FullName}\"";
        if (name == "Firefox")
        {
            arguments = $"--headless --no-remote --profile \"{profile.FullName}\"";
            await File.WriteAllTextAsync(
                Path.Combine(profile.FullName, "user.js"),
                """
                user_pref("media.autoplay.default", 0);
                user_pref("media.autoplay.blocking_policy", 0);
                user_pref("browser.shell.checkDefaultBrowser", false);
                user_pref("datareporting.policy.dataSubmissionEnabled", false);
                """,
                token
            );
        }

        var posts = Channel.CreateUnbounded<BrowserPost>();
        WebApplication server = await ServeAsync(page, posts.Writer, token);
        return new Browser(
            server,
            posts.Reader,
            profile,
            PeerProcess.Start(log, program, $"{arguments} {server.Urls.Single()}")
        );
    }

    // The next thing the page posts.
    public ValueTask<BrowserPost> ReceiveAsync(CancellationToken cancellationToken) =>
        _posts.ReadAsync(cancellationToken);

    public async ValueTask DisposeAsync()
    {
        _process.Dispose();
        await _server.DisposeAsync();

        // The browser's helper processes let go of the profile a moment after it ends.
        for (int attempt = 0; attempt < 20; attempt++)
        {
            try
            {
                _profile.Delete(recursive: true);
                return;
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                // Deliberately not logged: tried again, and what stays is in the temporary directory.
                await Task.Delay(TimeSpan.FromMilliseconds(100), TimeProvider.System);
            }
        }
    }

    // Browsers refuse pages on the ports of other protocols, 6697 of IRC for one; the last of them is 10080. The
    // system hands out the port, since it keeps some of them for others.
    private static async Task<WebApplication> ServeAsync(
        string page,
        ChannelWriter<BrowserPost> posts,
        CancellationToken token
    )
    {
        while (true)
        {
            WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
            _ = builder.Logging.ClearProviders();
            _ = builder.WebHost.UseUrls("http://127.0.0.1:0");
            WebApplication server = builder.Build();
            _ = server.MapGet("/", () => Results.Content(page, "text/html; charset=utf-8"));
            _ = server.MapPost("/", async (HttpRequest request) =>
            {
                using StreamReader reader = new(request.Body);
                BrowserPost post = new(
                    await reader.ReadToEndAsync(request.HttpContext.RequestAborted)
                );
                await posts.WriteAsync(post, request.HttpContext.RequestAborted);
                return await post.Answered.WaitAsync(request.HttpContext.RequestAborted);
            });
            await server.StartAsync(token);
            if (new Uri(server.Urls.Single()).Port > 10080)
            {
                return server;
            }

            await server.DisposeAsync();
        }
    }

    private static string? Find(string name)
    {
        string[] places = name switch
        {
            "Chrome" =>
            [
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                "/usr/bin/google-chrome",
                "/usr/bin/chromium",
                .. Installed("Google/Chrome/Application/chrome.exe"),
            ],
            "Edge" => [.. Installed("Microsoft/Edge/Application/msedge.exe")],
            _ =>
            [
                "/Applications/Firefox.app/Contents/MacOS/firefox",
                "/usr/bin/firefox",
                .. Installed("Mozilla Firefox/firefox.exe"),
            ],
        };
        return places.FirstOrDefault(File.Exists);
    }

    private static IEnumerable<string> Installed(string program) =>
        new[]
        {
            Environment.SpecialFolder.ProgramFiles,
            Environment.SpecialFolder.ProgramFilesX86,
        }.Select(folder => Path.Combine(Environment.GetFolderPath(folder), program));
}
