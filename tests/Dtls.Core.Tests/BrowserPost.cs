namespace Dtls.Core.Tests;

// What a page posted. It waits for the answer.
internal sealed record BrowserPost(string Text)
{
    private readonly TaskCompletionSource<string> _answer = new(
        TaskCreationOptions.RunContinuationsAsynchronously
    );

    public Task<string> Answered => _answer.Task;

    public void Answer(string text) => _answer.SetResult(text);
}
