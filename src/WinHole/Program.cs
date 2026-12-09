using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Options;
using WinHole;
using WinHole.Dns;
using WinHole.Filtering;
using WinHole.Stats;

var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = args,
    ContentRootPath = AppContext.BaseDirectory, // services start in C:\Windows\System32
});

builder.Host.UseWindowsService(o => o.ServiceName = "WinHole");

var options = builder.Configuration.GetSection(WinHoleOptions.Section).Get<WinHoleOptions>() ?? new WinHoleOptions();
builder.Services.Configure<WinHoleOptions>(builder.Configuration.GetSection(WinHoleOptions.Section));
builder.WebHost.UseUrls(options.WebUrls.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));

builder.Services.AddHttpClient("lists", c =>
{
    c.Timeout = TimeSpan.FromMinutes(2);
    c.DefaultRequestHeaders.UserAgent.ParseAdd("WinHole/0.1");
});
builder.Services.AddHttpClient("doh", c => c.Timeout = TimeSpan.FromSeconds(10));
builder.Services.AddSingleton<QueryStats>();
builder.Services.AddSingleton<UpstreamResolver>();
builder.Services.AddSingleton<FilterManager>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<FilterManager>());
builder.Services.AddSingleton<QueryHandler>();
builder.Services.AddHostedService<DnsServer>();
builder.Services.ConfigureHttpJsonOptions(o =>
{
    o.SerializerOptions.Converters.Add(new JsonStringEnumConverter());
    o.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.CamelCase;
});

var app = builder.Build();

// --- API protection -------------------------------------------------------------------------
// * AllowedHosts (appsettings) blocks DNS-rebinding attacks from web pages.
// * Mutating calls need the custom header X-WinHole, which a foreign web page cannot send without CORS.
// * Optional ApiToken for when the dashboard is exposed on the LAN.
app.Use(async (ctx, next) =>
{
    if (ctx.Request.Path.StartsWithSegments("/api"))
    {
        var opt = ctx.RequestServices.GetRequiredService<IOptions<WinHoleOptions>>().Value;
        if (!string.IsNullOrEmpty(opt.ApiToken) && ctx.Request.Headers["X-Api-Token"] != opt.ApiToken)
        {
            ctx.Response.StatusCode = 401;
            return;
        }
        if (!HttpMethods.IsGet(ctx.Request.Method) && !ctx.Request.Headers.ContainsKey("X-WinHole"))
        {
            ctx.Response.StatusCode = 403;
            await ctx.Response.WriteAsync("Missing X-WinHole header");
            return;
        }
    }
    await next();
});

app.MapGet("/", () =>
{
    using var s = typeof(Program).Assembly.GetManifestResourceStream("WinHole.index.html")!;
    using var reader = new StreamReader(s);
    return Results.Content(reader.ReadToEnd(), "text/html; charset=utf-8");
});

var api = app.MapGroup("/api");

api.MapGet("/summary", (QueryStats stats, FilterManager fm, UpstreamResolver up) =>
{
    var f = fm.Filter;
    return Results.Ok(new
    {
        version = typeof(Program).Assembly.GetName().Version?.ToString(3),
        blockingEnabled = fm.BlockingEnabled,
        disabledUntil = fm.DisabledUntil == DateTimeOffset.MaxValue ? null : fm.DisabledUntil,
        gravity = f.GravityCount,
        denylist = f.DenyCount,
        allowlist = f.AllowCount,
        regex = f.RegexCount,
        gravityUpdated = fm.LastGravityUpdate,
        lists = fm.Status,
        upstreams = up.Upstreams.Select(u => u.Display),
        dataDirectory = fm.DataDirectory,
        stats = stats.Summary(),
    });
});

api.MapGet("/queries", (QueryStats stats, int? limit, string? status, string? search, string? client) =>
{
    QueryStatus? st = Enum.TryParse<QueryStatus>(status, true, out var parsed) ? parsed : null;
    return Results.Ok(stats.Recent(Math.Clamp(limit ?? 100, 1, 5000), e =>
        (st == null || e.Status == st) &&
        (string.IsNullOrEmpty(search) || e.Domain.Contains(search, StringComparison.OrdinalIgnoreCase)) &&
        (string.IsNullOrEmpty(client) || e.Client == client)));
});

api.MapGet("/check/{domain}", (string domain, FilterManager fm) =>
{
    var d = ListParser.Normalize(domain);
    if (d == null) return Results.BadRequest("Invalid domain");
    var r = fm.Filter.Check(d);
    return Results.Ok(new { domain = d, verdict = r.Verdict.ToString(), reason = r.Reason });
});

var listFiles = new Dictionary<string, string>
{
    ["allow"] = FilterManager.AllowFile,
    ["deny"] = FilterManager.DenyFile,
    ["regex"] = FilterManager.RegexFile,
};

api.MapGet("/lists/{kind}", (string kind, FilterManager fm) =>
    listFiles.TryGetValue(kind, out var file) ? Results.Ok(fm.GetEntries(file)) : Results.NotFound());

api.MapPost("/lists/{kind}", (string kind, ListEntry body, FilterManager fm) =>
    !listFiles.TryGetValue(kind, out var file) ? Results.NotFound()
    : fm.Edit(file, body.Entry ?? "", add: true) ? Results.Ok() : Results.BadRequest("Invalid entry"));

api.MapDelete("/lists/{kind}", (string kind, string entry, FilterManager fm) =>
    !listFiles.TryGetValue(kind, out var file) ? Results.NotFound()
    : fm.Edit(file, entry, add: false) ? Results.Ok() : Results.BadRequest("Invalid entry"));

api.MapPost("/gravity/update", async (FilterManager fm, CancellationToken ct) =>
{
    await fm.UpdateGravityAsync(useCacheOnly: false, ct);
    return Results.Ok(fm.Status);
});

api.MapPost("/disable", (FilterManager fm, double? minutes) => { fm.Disable(minutes); return Results.Ok(); });
api.MapPost("/enable", (FilterManager fm) => { fm.Enable(); return Results.Ok(); });

app.Run();

record ListEntry(string? Entry);
