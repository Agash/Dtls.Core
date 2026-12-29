using System.ComponentModel;
using System.Diagnostics;
using System.Text.RegularExpressions;

namespace Dtls.Core.Tests;

// A peer program whose output is watched line by line, and copied to the test's log.
internal sealed class PeerProcess : IDisposable
{
    private readonly Process _process;
    private readonly TestLog _output = new();
    private readonly TestLog _testLog;

    private PeerProcess(Process process, TestLog testLog)
    {
        _process = process;
        _testLog = testLog;
        process.OutputDataReceived += (_, e) => Append(e.Data);
        process.ErrorDataReceived += (_, e) => Append(e.Data);
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
    }

    public static PeerProcess Start(
        TestLog testLog,
        string fileName,
        string arguments,
        string workingDirectory = ""
    )
    {
        ProcessStartInfo start = new(fileName, arguments)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            WorkingDirectory = workingDirectory,
        };
        Process? process = null;
        try
        {
            process = Process.Start(start);
        }
        catch (Win32Exception error)
        {
            testLog.AppendLine(error.Message);
        }

        if (process is null)
        {
            Assert.Inconclusive($"{fileName} is not on the PATH.");
        }

        return new PeerProcess(process, testLog);
    }

    public Task WriteLineAsync(string line, CancellationToken cancellationToken) =>
        _process.StandardInput.WriteLineAsync(line.AsMemory(), cancellationToken);

    public Task WaitForAsync(string text, CancellationToken cancellationToken) =>
        _output.WaitForAsync(text, cancellationToken);

    public Task<string> WaitForAsync(Regex pattern, CancellationToken cancellationToken) =>
        _output.WaitForAsync(pattern, cancellationToken);

    // Everything a program prints that ends by itself.
    public async Task<string> ReadToEndAsync(CancellationToken cancellationToken)
    {
        await _process.WaitForExitAsync(cancellationToken);
        return _output.ToString();
    }

    public void Dispose()
    {
        if (!_process.HasExited)
        {
            _process.Kill(entireProcessTree: true);
            _process.WaitForExit();
        }

        _process.Dispose();
        _output.Dispose();
    }

    private void Append(string? line)
    {
        if (line is not null)
        {
            _output.AppendLine(line);
            _testLog.AppendLine($"{_process.StartInfo.FileName}: {line}");
        }
    }
}
