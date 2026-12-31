#!/usr/bin/env dotnet
// Merges the Cobertura reports of several machines into one and writes a summary of it.
//
//   dotnet run eng/MergeCoverage.cs -- <folder with *.cobertura.xml> <merged file> [summary file] [--exclude <pattern>]
//
// --exclude leaves out the source files its pattern names: a repository-relative path with * and ?, given once each.
// The summary is Markdown, added to the end of its file, or written to the console without one.

#:property PublishAot=false
#:property GenerateDocumentationFile=false

using System.Diagnostics;
using System.Globalization;
using System.IO.Enumeration;
using System.Text.RegularExpressions;
using System.Xml.Linq;

List<string> paths = [];
List<string> excluded = [];
for (int i = 0; i < args.Length; i++)
{
    switch (args[i])
    {
        case "--exclude" when i + 1 < args.Length:
            excluded.Add(args[++i]);
            break;
        case var path when !path.StartsWith("--", StringComparison.Ordinal):
            paths.Add(path);
            break;
        default:
            Console.Error.WriteLine($"'{args[i]}' is not an option, or its value is missing.");
            return 2;
    }
}

if (paths.Count is not (2 or 3))
{
    Console.Error.WriteLine("Name the folder with the reports and the file to write.");
    return 2;
}

string work = Directory.CreateTempSubdirectory("coverage-").FullName;
try
{
    List<string> reports = [];
    foreach (
        string report in Directory.EnumerateFiles(
            paths[0],
            "*.cobertura.xml",
            SearchOption.AllDirectories
        )
    )
    {
        // A report names the sources by where they were on its machine, and the merge matches files by name.
        var document = XDocument.Load(report);
        foreach (XAttribute file in document.Descendants().Attributes("filename"))
        {
            file.Value = Regex.Replace(
                file.Value.Replace('\\', '/'),
                "^.*?/(?=(?:src|tests|samples)/)",
                ""
            );
        }

        document
            .Descendants("class")
            .Where(type =>
                excluded.Exists(pattern =>
                    FileSystemName.MatchesSimpleExpression(
                        pattern,
                        type.Attribute("filename")!.Value
                    )
                )
            )
            .Remove();

        foreach (XElement source in document.Descendants("source"))
        {
            source.Value = ".";
        }

        string normalized = Path.Combine(work, $"{reports.Count}.cobertura.xml");
        document.Save(normalized);
        reports.Add(normalized);
    }

    if (reports.Count == 0)
    {
        Console.Error.WriteLine($"There are no reports in {paths[0]}.");
        return 1;
    }

    ProcessStartInfo merge = new(
        "dotnet",
        [
            "dnx",
            "dotnet-coverage@18.11.2",
            "--yes",
            "--",
            "merge",
            "--output",
            paths[1],
            "--output-format",
            "cobertura",
            .. reports,
        ]
    );
    ProcessExitStatus merged = await Process.RunAsync(merge);
    if (merged.ExitCode != 0)
    {
        return merged.ExitCode;
    }
}
finally
{
    Directory.Delete(work, recursive: true);
}

XElement total = XDocument.Load(paths[1]).Root!;
if (!total.Descendants("package").Any())
{
    Console.WriteLine("::warning::The coverage reports are empty.");
    return 0;
}

string[] summary =
[
    "### Coverage",
    "",
    "| Metric | Covered | Total | Rate |",
    "| --- | ---: | ---: | ---: |",
    $"| Lines | {total.Attribute("lines-covered")!.Value} | {total.Attribute("lines-valid")!.Value} | {Percent(total, "line-rate")} |",
    $"| Branches | {total.Attribute("branches-covered")!.Value} | {total.Attribute("branches-valid")!.Value} | {Percent(total, "branch-rate")} |",
    "",
    "| Assembly | Lines | Branches |",
    "| --- | ---: | ---: |",
    .. total
        .Descendants("package")
        .OrderBy(static package => package.Attribute("name")!.Value, StringComparer.Ordinal)
        .Select(static package =>
            $"| {package.Attribute("name")!.Value} | {Percent(package, "line-rate")} | {Percent(package, "branch-rate")} |"
        ),
];
if (paths.Count == 3)
{
    await File.AppendAllLinesAsync(paths[2], summary);
}
else
{
    Console.WriteLine(string.Join(Environment.NewLine, summary));
}

return 0;

static string Percent(XElement element, string name) =>
    double.Parse(element.Attribute(name)!.Value, CultureInfo.InvariantCulture)
        .ToString("P1", CultureInfo.InvariantCulture);
