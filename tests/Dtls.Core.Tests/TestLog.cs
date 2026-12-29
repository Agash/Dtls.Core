using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;

namespace Dtls.Core.Tests;

// What connections log at every level, or what a peer program prints: tests wait for a line of it, and print it
// when they fail.
internal sealed class TestLog : ILoggerFactory, ILogger
{
    private readonly Lock _lock = new();
    private readonly StringBuilder _text = new();
    private TaskCompletionSource _added = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public void AppendLine(string line)
    {
        TaskCompletionSource added;
        lock (_lock)
        {
            _ = _text.AppendLine(line);
            added = _added;
            _added = new(TaskCreationOptions.RunContinuationsAsynchronously);
        }

        added.SetResult();
    }

    public Task WaitForAsync(string text, CancellationToken cancellationToken) =>
        WaitForAsync(
            log => log.Contains(text, StringComparison.Ordinal) ? text : null,
            cancellationToken
        );

    // The pattern's group "value" once it matches.
    public Task<string> WaitForAsync(Regex pattern, CancellationToken cancellationToken) =>
        WaitForAsync(
            log =>
                pattern.Match(log) is { Success: true } match ? match.Groups["value"].Value : null,
            cancellationToken
        );

    public ILogger CreateLogger(string categoryName) => this;

    public void AddProvider(ILoggerProvider provider) { }

    public IDisposable? BeginScope<TState>(TState state)
        where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(
        LogLevel logLevel,
        EventId eventId,
        TState state,
        Exception? exception,
        Func<TState, Exception?, string> formatter
    ) =>
        AppendLine(
            exception is null
                ? $"{logLevel} {formatter(state, exception)}"
                : $"{logLevel} {formatter(state, exception)}{Environment.NewLine}{exception.Message}"
        );

    public override string ToString()
    {
        lock (_lock)
        {
            return _text.ToString();
        }
    }

    public void Dispose() { }

    private async Task<string> WaitForAsync(
        Func<string, string?> find,
        CancellationToken cancellationToken
    )
    {
        while (true)
        {
            Task added;
            lock (_lock)
            {
                if (find(_text.ToString()) is { } found)
                {
                    return found;
                }

                added = _added.Task;
            }

            await added.WaitAsync(cancellationToken);
        }
    }
}
