using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.UseCases;
using Moq;

namespace Ez.Hress.Auth.UnitTest.UseCases;

public class PasswordAttemptsInteractorTests
{
    private readonly InMemoryPasswordAttempts _rows = new();
    private readonly Clock _clock = new();
    private readonly PasswordAttemptsInteractor _interactor;

    public PasswordAttemptsInteractorTests()
    {
        _interactor = InMemoryPasswordAttempts.Interactor(_rows, _clock);
    }

    [Fact]
    public async Task Count_WaitDoublesUpToMaximum()
    {
        await CountAsync(PasswordAttemptsInteractor.FreeAttempts);

        foreach (var seconds in new[] { 30, 60, 120, 240, 480, 900, 900 })
        {
            Assert.Equal(TimeSpan.FromSeconds(seconds), await WaitAsync());
            _clock.Now += TimeSpan.FromSeconds(seconds) - TimeSpan.FromTicks(1);
            await Assert.ThrowsAsync<TooManyAttemptsException>(() => _interactor.CountLoginAsync(220, "user"));
            _clock.Now += TimeSpan.FromTicks(1);
            await CountAsync(1);
        }
    }

    [Fact]
    public async Task Count_ManyAttempts_WaitStaysAtMaximum()
    {
        await _rows.SavePasswordAttempts(await _interactor.CountLoginAsync(220, "user"), new PasswordAttempts(int.MaxValue - 1, _clock.Now, _clock.Now, "1"));
        await CountAsync(1);
        Assert.Equal(PasswordAttemptsInteractor.MaximumWait, await WaitAsync());
    }

    [Fact]
    public async Task Count_RefusedAttempts_DoNotExtendTheWait()
    {
        await CountAsync(PasswordAttemptsInteractor.FreeAttempts);
        for (var i = 0; i < 20; i++)
            await WaitAsync();
        _clock.Now += PasswordAttemptsInteractor.FirstWait;
        await CountAsync(1);
    }

    [Fact]
    public async Task Count_StartsOverAfterADay()
    {
        await CountAsync(PasswordAttemptsInteractor.FreeAttempts);
        _clock.Now += PasswordAttemptsInteractor.ForgetAfter + TimeSpan.FromTicks(1);
        await CountAsync(PasswordAttemptsInteractor.FreeAttempts);
        Assert.Equal(PasswordAttemptsInteractor.FirstWait, await WaitAsync());
    }

    [Fact]
    public async Task Reset_StartsOver()
    {
        var key = await CountAsync(PasswordAttemptsInteractor.FreeAttempts);
        await _interactor.ResetAsync(key);
        await CountAsync(PasswordAttemptsInteractor.FreeAttempts);
    }

    [Fact]
    public async Task Count_ParallelAttempts_AreAllCounted()
    {
        var results = await Task.WhenAll(Enumerable.Range(0, 200).Select(_ => Task.Run(async () =>
        {
            try
            {
                await _interactor.CountLoginAsync(220, "user");
                return 1;
            }
            catch (TooManyAttemptsException)
            {
                return 0;
            }
        })));
        Assert.Equal(PasswordAttemptsInteractor.FreeAttempts, results.Sum());
    }

    [Fact]
    public async Task Count_AlwaysOvertaken_IsRefused()
    {
        var dataAccess = new Mock<IPasswordAttemptsDataAccess>();
        var ex = await Assert.ThrowsAsync<TooManyAttemptsException>(() => InMemoryPasswordAttempts.Interactor(dataAccess.Object).CountLoginAsync(220, "user"));
        Assert.True(ex.RetryAfter > TimeSpan.Zero);
    }

    [Theory]
    [InlineData("user", "USER")]
    [InlineData("user", "user  ")]
    [InlineData("user", "ｕｓｅｒ")]
    public async Task CountLogin_SpellingsSqlServerTreatsAsEqual_ShareCount(string first, string second)
    {
        Assert.Equal(await _interactor.CountLoginAsync(null, first), await _interactor.CountLoginAsync(null, second));
        Assert.Equal(await _interactor.CountLoginAsync(220, first), await _interactor.CountLoginAsync(220, second));
    }

    [Fact]
    public async Task Count_DifferentUsersAndPurposes_AreSeparate()
    {
        string[] keys =
        [
            await _interactor.CountLoginAsync(220, "user"),
            await _interactor.CountLoginAsync(221, "user"),
            await _interactor.CountLoginAsync(null, "220"),
            await _interactor.CountLoginAsync(null, "nobody"),
            await _interactor.CountChangeAsync(220),
        ];
        Assert.Equal(keys.Length, keys.Distinct().Count());
    }

    [Fact]
    public async Task CountLogin_InvalidUnicode_IsCounted()
    {
        await _interactor.CountLoginAsync(null, "\ud83d");
        Assert.Single(_rows.Keys);
    }

    [Fact]
    public async Task CountLogin_DoesNotStoreTheTypedText()
    {
        await _interactor.CountLoginAsync(null, "typed-by-mistake");
        Assert.Matches("^[0-9A-F]{64}$", Assert.Single(_rows.Keys));
    }

    private async Task<string> CountAsync(int times)
    {
        var key = string.Empty;
        for (var i = 0; i < times; i++)
            key = await _interactor.CountLoginAsync(220, "user");
        return key;
    }

    private async Task<TimeSpan> WaitAsync() =>
        (await Assert.ThrowsAsync<TooManyAttemptsException>(() => _interactor.CountLoginAsync(220, "user"))).RetryAfter;

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2026, 12, 25, 12, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }
}
