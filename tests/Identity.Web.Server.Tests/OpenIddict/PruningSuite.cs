using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Norse.Identity.EntityFramework;
using OpenIddict.Abstractions;
using OpenIddict.Core;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Norse.Identity.Web.Server.Tests.OpenIddict;

/// <summary>
///     OpenIddict's own pruning against a real database, once per provider: one pass of what its background service runs
///     (each manager's <c>PruneAsync</c> in its order, tokens then authorizations then sessions, at each kind's
///     <c>Minimum*Lifespan</c> from the production composition's options), over the production managers and Norse stores,
///     removes what OpenIddict's semantics name and keeps everything else.
/// </summary>
/// <remarks>
///     <para>
///         The schema is what makes that order work: <c>tokens</c> reference <c>sessions</c> and <c>authorizations</c>
///         without a cascade, and a session's link to its authorization cascades. OpenIddict prunes an authorization once
///         no token references it, without looking at its sessions, and prunes authorizations before sessions, so a
///         non-cascading session link would fail the authorization prune's whole batch on every run.
///     </para>
///     <para>
///         Test methods are <see langword="protected" /> for the reason <see cref="TemporalIdentityVersioningSuite" />
///         records: xUnit discovers them on each <see langword="sealed" /> provider class. Every assertion reads only the
///         rows its fact seeded, since the database is the collection's.
///     </para>
/// </remarks>
/// <param name="fixture">The provider's shared real-database, real-DI fixture.</param>
public abstract class PruningSuite(IdentityFixture fixture)
{
	/// <summary>The skip reason for a host that cannot run the provider's container.</summary>
	protected const string UntestableReason = "Requires a running Docker daemon on a host other than Windows on ARM.";

	/// <summary>
	///     The <c>SkipUnless</c> gate. True here, which is right for Postgres; a provider class whose container a
	///     host cannot run hides it with its own.
	/// </summary>
	public static bool IsTestable => true;

	static CancellationToken Cancellation => TestContext.Current.CancellationToken;

	/// <summary>Past every minimum lifespan.</summary>
	static DateTime Old => DateTime.UtcNow.AddDays(-30);

	/// <summary>Inside every minimum lifespan.</summary>
	static DateTime Recent => DateTime.UtcNow.AddDays(-1);

	[Fact(SkipUnless = nameof(IsTestable), Skip = UntestableReason)]
	protected async Task Prunes_a_dead_chain_in_OpenIddicts_order()
	{
		fixture.SkipUnlessAvailable();
		NorseOpenIddictAuthorization revoked = Authorization(Old, Statuses.Revoked, AuthorizationTypes.Permanent),
			adHoc = Authorization(Old, Statuses.Valid, AuthorizationTypes.AdHoc);
		var session = Session(Old, Statuses.Revoked, revoked.Id);
		NorseOpenIddictToken redeemed = Token(Old, Statuses.Redeemed, DateTime.UtcNow.AddDays(1), revoked.Id, session.Id),
			expired = Token(Old, Statuses.Valid, DateTime.UtcNow.AddDays(-1));
		await SeedAsync(revoked, adHoc, session, redeemed, expired);

		await PruneOnceAsync();

		(await RemainingAsync(revoked.Id, adHoc.Id, session.Id, redeemed.Id, expired.Id)).ShouldBeEmpty();
	}

	/// <summary>
	///     The case a non-cascading session link fails: OpenIddict prunes the authorization while its session is still
	///     valid, and before it ever prunes sessions. The cascade takes the session with it.
	/// </summary>
	[Fact(SkipUnless = nameof(IsTestable), Skip = UntestableReason)]
	protected async Task A_pruned_authorization_takes_its_live_session_with_it()
	{
		fixture.SkipUnlessAvailable();
		var revoked = Authorization(Old, Statuses.Revoked, AuthorizationTypes.Permanent);
		var session = Session(Old, Statuses.Valid, revoked.Id);
		await SeedAsync(revoked, session);

		await PruneOnceAsync();

		(await RemainingAsync(revoked.Id, session.Id)).ShouldBeEmpty();
	}

	[Fact(SkipUnless = nameof(IsTestable), Skip = UntestableReason)]
	protected async Task Live_rows_are_kept()
	{
		fixture.SkipUnlessAvailable();
		NorseOpenIddictAuthorization permanent = Authorization(Old, Statuses.Valid, AuthorizationTypes.Permanent),
			recentAuthorization = Authorization(Recent, Statuses.Revoked, AuthorizationTypes.Permanent);
		NorseOpenIddictSession live = Session(Old, Statuses.Valid),
			recentSession = Session(Recent, Statuses.Revoked);
		NorseOpenIddictToken unexpired = Token(Old, Statuses.Valid, DateTime.UtcNow.AddDays(1), permanent.Id),
			recentToken = Token(Recent, Statuses.Revoked, DateTime.UtcNow.AddDays(-1));
		await SeedAsync(permanent, recentAuthorization, live, recentSession, unexpired, recentToken);
		Guid[] seeded = [permanent.Id, recentAuthorization.Id, live.Id, recentSession.Id, unexpired.Id, recentToken.Id];

		await PruneOnceAsync();

		(await RemainingAsync(seeded)).ShouldBe(seeded, ignoreOrder: true);
	}

	[Fact(SkipUnless = nameof(IsTestable), Skip = UntestableReason)]
	protected async Task A_session_with_an_attached_token_survives_until_its_token_is_pruned()
	{
		fixture.SkipUnlessAvailable();
		var session = Session(Old, Statuses.Revoked);
		var token = Token(Old, Statuses.Valid, DateTime.UtcNow.AddDays(1), session: session.Id);
		await SeedAsync(session, token);

		await PruneOnceAsync();

		(await RemainingAsync(session.Id, token.Id)).ShouldBe([session.Id, token.Id], ignoreOrder: true);

		var (context, _) = await fixture.CreateScopeAsync();
		(await context.Set<NorseOpenIddictToken>()
			.Where(t => t.Id == token.Id)
			.ExecuteUpdateAsync(static setters => setters.SetProperty(static t => t.Status, Statuses.Revoked), Cancellation)).ShouldBe(1);

		await PruneOnceAsync();

		(await RemainingAsync(session.Id, token.Id)).ShouldBeEmpty();
	}

	/// <summary>
	///     One pass of OpenIddict's background service: tokens, then authorizations, then sessions, each at
	///     <c>now − Minimum*Lifespan</c> read from the production options. Unlike the service, an exception is not
	///     swallowed, so a failed prune fails the fact.
	/// </summary>
	async Task PruneOnceAsync()
	{
		using var scope = fixture.CreateOwnedScope();
		var services = scope.ServiceProvider;
		var options = services.GetRequiredService<IOptionsMonitor<OpenIddictCoreOptions>>().CurrentValue;
		var now = options.TimeProvider.GetUtcNow();

		await services.GetRequiredService<IOpenIddictTokenManager>()
			.PruneAsync(now - options.MinimumTokenLifespan, Cancellation);
		await services.GetRequiredService<IOpenIddictAuthorizationManager>()
			.PruneAsync(now - options.MinimumAuthorizationLifespan, Cancellation);
		await services.GetRequiredService<IOpenIddictSessionManager>()
			.PruneAsync(now - options.MinimumSessionLifespan, Cancellation);
	}

	async Task SeedAsync(params object[] entities)
	{
		var (context, _) = await fixture.CreateScopeAsync();
		context.AddRange(entities);
		await context.SaveChangesAsync(Cancellation);
	}

	/// <summary>Which of <paramref name="ids" /> are still a token, a session or an authorization.</summary>
	async Task<List<Guid>> RemainingAsync(params Guid[] ids)
	{
		var (context, _) = await fixture.CreateScopeAsync();
		return await context.Set<NorseOpenIddictToken>().Where(t => ids.Contains(t.Id)).Select(static t => t.Id)
			.Concat(context.Set<NorseOpenIddictSession>().Where(s => ids.Contains(s.Id)).Select(static s => s.Id))
			.Concat(context.Set<NorseOpenIddictAuthorization>().Where(a => ids.Contains(a.Id)).Select(static a => a.Id))
			.ToListAsync(Cancellation);
	}

	static NorseOpenIddictAuthorization Authorization(DateTime created, string status, string type) =>
		new()
		{
			Id = Guid.CreateVersion7(),
			CreationDate = created,
			Status = status,
			Subject = $"pruning-{Guid.NewGuid():N}",
			Type = type
		};

	static NorseOpenIddictSession Session(DateTime created, string status, Guid? authorization = null) =>
		new()
		{
			Id = Guid.CreateVersion7(),
			AuthorizationId = authorization,
			CreationDate = created,
			Status = status,
			Subject = $"pruning-{Guid.NewGuid():N}"
		};

	static NorseOpenIddictToken Token(DateTime created, string status, DateTime expires, Guid? authorization = null,
		Guid? session = null) =>
		new()
		{
			Id = Guid.CreateVersion7(),
			AuthorizationId = authorization,
			SessionId = session,
			CreationDate = created,
			ExpirationDate = expires,
			Status = status,
			Subject = $"pruning-{Guid.NewGuid():N}",
			Type = TokenTypeIdentifiers.RefreshToken
		};
}
