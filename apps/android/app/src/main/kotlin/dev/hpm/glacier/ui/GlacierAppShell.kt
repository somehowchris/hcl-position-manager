package dev.hpm.glacier.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.NavigationDrawerItem
import androidx.compose.material3.NavigationDrawerItemDefaults
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.PermanentDrawerSheet
import androidx.compose.material3.PermanentNavigationDrawer
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.VerticalDivider
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTag
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import dev.hpm.glacier.bridge.AppCommand
import dev.hpm.glacier.bridge.AppEffect
import dev.hpm.glacier.bridge.AppRoute
import dev.hpm.glacier.bridge.ConnectivityState
import dev.hpm.glacier.bridge.ContrastPreference
import dev.hpm.glacier.bridge.CvdPreference
import dev.hpm.glacier.bridge.FleetPositionRow
import dev.hpm.glacier.bridge.HpmCoreRepository
import dev.hpm.glacier.bridge.OnboardingStage
import dev.hpm.glacier.bridge.OperatingMode
import dev.hpm.glacier.bridge.PrivacyMode
import dev.hpm.glacier.bridge.ShellSlice
import dev.hpm.glacier.bridge.ThemePreference
import dev.hpm.glacier.design.GlacierAmountFormatter
import dev.hpm.glacier.design.GlacierBrandMark
import dev.hpm.glacier.design.GlacierIcons
import dev.hpm.glacier.design.LocalGlacierColors
import dev.hpm.glacier.design.LocalGlacierSpacing
import dev.hpm.glacier.design.LocalGlacierType
import dev.hpm.glacier.design.ProvideDarkFieldGlacierColors
import dev.hpm.glacier.design.SnapshotPinPill
import dev.hpm.glacier.design.glacierMinTouchTarget
import dev.hpm.glacier.design.glacierTestTag
import dev.hpm.glacier.link.HpmLinkSheet
import dev.hpm.glacier.signing.SigningHandoffSheet
import dev.hpm.glacier.signing.SigningHandoffViewModel
import dev.hpm.glacier.ui.screens.FleetScreen
import dev.hpm.glacier.ui.screens.HistoryScreen
import dev.hpm.glacier.ui.screens.OnboardingScreen
import dev.hpm.glacier.ui.screens.RailMapScreen
import dev.hpm.glacier.ui.screens.ReviewScreen
import dev.hpm.glacier.ui.screens.SagaTrackerScreen
import dev.hpm.glacier.ui.screens.ScoreScreen
import dev.hpm.glacier.ui.screens.SentinelShieldScreen
import dev.hpm.glacier.ui.screens.StrataScreen

/**
 * Unified 4 primary destinations + Search (`Fable 5.2 Sample 2 P1` — eliminates buried `More` hub!).
 *
 * 1. [REVIEW]: Review Desk
 * 2. [POSITIONS]: Fleet, Strata, History
 * 3. [SCORE]: HCL Strategy Score, Rail Map
 * 4. [PROTECTION]: Sentinel Shield, Cross-Chain Sagas
 */
private enum class PrimaryDestination(
    val id: String,
    val label: String,
    val icon: ImageVector,
    val defaultRoute: AppRoute,
    val routes: List<AppRoute>,
) {
    REVIEW("review", "Review", GlacierIcons.NavReview, AppRoute.REVIEW, listOf(AppRoute.REVIEW)),
    POSITIONS(
        "positions",
        "Positions",
        GlacierIcons.NavFleet,
        AppRoute.FLEET,
        listOf(AppRoute.FLEET, AppRoute.STRATA, AppRoute.HISTORY),
    ),
    SCORE(
        "score",
        "Score",
        GlacierIcons.NavScore,
        AppRoute.SCORE,
        listOf(AppRoute.SCORE, AppRoute.RAIL_MAP),
    ),
    PROTECTION(
        "protection",
        "Protection",
        GlacierIcons.NavSentinel,
        AppRoute.SENTINEL,
        listOf(AppRoute.SENTINEL, AppRoute.SAGAS),
    ),
    ;

    companion object {
        fun forRoute(route: AppRoute): PrimaryDestination =
            entries.firstOrNull { route in it.routes } ?: REVIEW
    }
}

@Immutable
private data class ShellChromeState(
    val activeRoute: AppRoute,
    val onboardingStage: OnboardingStage,
    val operatingMode: OperatingMode,
    val watchOnlyAddress: String?,
    val connectivity: ConnectivityState,
    val privacyMode: PrivacyMode,
    val localeTag: String,
    val statusBanner: String?,
    val pinnedChainLabel: String,
    val pinnedBlockNumber: Long,
) {
    companion object {
        fun from(shell: ShellSlice): ShellChromeState = ShellChromeState(
            activeRoute = shell.activeRoute,
            onboardingStage = shell.onboardingStage,
            operatingMode = shell.operatingMode,
            watchOnlyAddress = shell.watchOnlyAddress,
            connectivity = shell.connectivity,
            privacyMode = shell.privacyMode,
            localeTag = shell.localeTag,
            statusBanner = shell.statusBanner,
            pinnedChainLabel = shell.snapshotPin.chainLabel,
            pinnedBlockNumber = shell.snapshotPin.blockNumber,
        )
    }
}

/**
 * Adaptive Material 3 Expressive shell supporting phone (`NavigationBar`), foldable/tablet
 * (`NavigationRail`), and expanded tablet (`PermanentNavigationDrawer`) (`SPEC-16 §5.2.5`).
 *
 * - Real navigation back stack for predictive back (`BackHandler`).
 * - Tick-free root chrome subscription (`ShellChromeState` excludes 1 Hz `nowUnixMs` and
 *   `snapshotPin.ageSeconds`); high-frequency clocks are scoped to leaf composables
 *   ([LiveSnapshotPinPill], modal sheet hosts, and active route bodies), and `review`/`fleet`
 *   are never double-collected at the root.
 * - Clear `OperatingMode.DEMO_LOCKED` banner (`"Read-Only Demo — Signing Locked"`) and fail-closed
 *   journal error banner (`P0-01`, `P0-05`).
 * - Incident-bound Sentinel (`PrepareSentinelExit`) & Saga (`PrepareSagaWave1Review`) Review Desk
 *   wiring (`P0-07`).
 * - Exposes `testTagsAsResourceId = true` at the root for `uiautomator` / `AndroidEmulatorDriver`.
 */
@Composable
fun GlacierAppShell(
    repository: HpmCoreRepository,
    signingViewModel: SigningHandoffViewModel,
    isSigningSheetOpen: Boolean,
    externalOpenLinkSheet: Boolean = false,
    onExternalLinkSheetHandled: () -> Unit = {},
    notificationsPermissionGranted: Boolean = true,
    onRequestNotificationPermission: () -> Unit = {},
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current

    // Tick-free chrome projection: 1 Hz AppCommand.Tick updates nowUnixMs/ageSeconds without
    // recomposing the root shell, navigation chrome, or inactive screens.
    val initialChrome = remember(repository) { ShellChromeState.from(repository.shell.value) }
    val shellChromeFlow = remember(repository) {
        repository.shell.map(ShellChromeState::from).distinctUntilChanged()
    }
    val shellChrome by shellChromeFlow.collectAsStateWithLifecycle(initialValue = initialChrome)

    val initialReviewHasHazard = remember(repository) { repository.review.value.hazard != null }
    val reviewHasHazardFlow = remember(repository) {
        repository.review.map { it.hazard != null }.distinctUntilChanged()
    }
    val reviewHasHazard by reviewHasHazardFlow.collectAsStateWithLifecycle(initialValue = initialReviewHasHazard)
    val journalError by repository.journalError.collectAsStateWithLifecycle()

    var showSearchSheet by rememberSaveable { mutableStateOf(false) }
    var showHpmLinkSheet by rememberSaveable { mutableStateOf(false) }
    val backStack = remember { mutableStateListOf<AppRoute>() }
    val snackbarHostState = remember { SnackbarHostState() }

    fun navigateTo(route: AppRoute) {
        val current = repository.shell.value.activeRoute
        if (current != route) {
            if (backStack.lastOrNull() != current) {
                backStack.add(current)
                if (backStack.size > 16) {
                    backStack.removeAt(0)
                }
            }
            repository.dispatch(AppCommand.Navigate(route))
        }
    }

    LaunchedEffect(externalOpenLinkSheet) {
        if (externalOpenLinkSheet) {
            showHpmLinkSheet = true
            onExternalLinkSheetHandled()
        }
    }

    LaunchedEffect(repository) {
        repository.effects.collect { effect ->
            if (effect is AppEffect.ToastNotice) {
                snackbarHostState.showSnackbar(effect.message)
            }
        }
    }

    val showOnboarding = shellChrome.onboardingStage == OnboardingStage.WELCOME ||
        shellChrome.onboardingStage == OnboardingStage.WATCH_ONLY_ADDRESS ||
        shellChrome.onboardingStage == OnboardingStage.DISCOVERING_LOCAL_NODE

    if (showOnboarding) {
        Box(modifier = Modifier.fillMaxSize().semantics { testTagsAsResourceId = true }) {
            OnboardingScreen(
                stage = shellChrome.onboardingStage,
                statusBanner = shellChrome.statusBanner,
                onConnectLiveBackend = { url ->
                    repository.dispatch(AppCommand.ConnectLiveBackend(url))
                },
                onEnterDemoPortfolio = {
                    repository.dispatch(AppCommand.EnterDemoMode)
                },
                onWatchOnlyAddress = { addr ->
                    repository.dispatch(AppCommand.SetWatchOnlyAddress(addr))
                },
                onStageChange = { stage ->
                    repository.dispatch(AppCommand.SetOnboardingStage(stage))
                },
                onOpenQrPairing = { showHpmLinkSheet = true },
            )
        }
        if (showHpmLinkSheet) {
            HpmLinkSheetHost(
                repository = repository,
                markPairedOnConfirm = true,
                onDismiss = { showHpmLinkSheet = false },
            )
        }
        return
    }

    // Real Predictive Back stack: close sheets first, then pop visited routes cleanly
    BackHandler(enabled = showSearchSheet || showHpmLinkSheet || backStack.isNotEmpty()) {
        when {
            showHpmLinkSheet -> showHpmLinkSheet = false
            showSearchSheet -> showSearchSheet = false
            backStack.isNotEmpty() -> {
                val previous = backStack.removeAt(backStack.lastIndex)
                repository.dispatch(AppCommand.Navigate(previous))
            }
        }
    }

    val isPrivacyRedacted = shellChrome.privacyMode == PrivacyMode.REDACTED
    val isOffline = shellChrome.connectivity == ConnectivityState.OFFLINE_503
    val activeDest = PrimaryDestination.forRoute(shellChrome.activeRoute)
    val usesDarkHeroTopBar = (shellChrome.activeRoute == AppRoute.REVIEW && !reviewHasHazard) ||
        shellChrome.activeRoute == AppRoute.FLEET
    val topBarBg = if (usesDarkHeroTopBar) colors.glacierField else colors.chromeBarContainer
    val topBarFg = if (usesDarkHeroTopBar) colors.onGlacierField else colors.ink
    val pinnedBlockDisplay = remember(shellChrome.pinnedBlockNumber, shellChrome.localeTag) {
        GlacierAmountFormatter.formatBlockNumber(
            shellChrome.pinnedBlockNumber,
            shellChrome.localeTag,
        )
    }

    val topBar: @Composable () -> Unit = {
        val barBody: @Composable () -> Unit = {
            Column(modifier = Modifier.background(topBarBg)) {
                TopAppBar(
                    colors = TopAppBarDefaults.topAppBarColors(
                        containerColor = topBarBg,
                        titleContentColor = topBarFg,
                        actionIconContentColor = topBarFg,
                    ),
                    title = {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            GlacierBrandMark(size = 20.dp, onDarkField = usesDarkHeroTopBar)
                            Text(
                                text = "Glacier",
                                style = type.title,
                                color = topBarFg,
                            )
                        }
                    },
                    actions = {
                        LiveSnapshotPinPill(
                            repository = repository,
                            isOffline = isOffline,
                            onDarkField = usesDarkHeroTopBar,
                        )
                        IconButton(
                            onClick = { repository.dispatch(AppCommand.TogglePrivacy) },
                            modifier = Modifier
                                .glacierMinTouchTarget()
                                .glacierTestTag(
                                    "hpm.shell.privacy-toggle-btn",
                                    if (isPrivacyRedacted) "Show financial amounts" else "Redact financial amounts",
                                ),
                        ) {
                            Icon(
                                imageVector = if (isPrivacyRedacted) GlacierIcons.EyeRedacted else GlacierIcons.EyeVisible,
                                contentDescription = if (isPrivacyRedacted) "Show amounts" else "Hide amounts",
                                tint = topBarFg,
                                modifier = Modifier.size(20.dp),
                            )
                        }
                        IconButton(
                            onClick = { showHpmLinkSheet = true },
                            modifier = Modifier
                                .glacierMinTouchTarget()
                                .glacierTestTag("hpm.shell.hpm-link-btn", "Open HPM-LINK/1 desktop continuity"),
                        ) {
                            Icon(
                                imageVector = GlacierIcons.LinkDevice,
                                contentDescription = "Desktop continuity",
                                tint = topBarFg,
                                modifier = Modifier.size(20.dp),
                            )
                        }
                    },
                )
                if (activeDest.routes.size > 1) {
                    SubRouteUnderlineBar(
                        routes = activeDest.routes,
                        activeRoute = shellChrome.activeRoute,
                        onDarkField = usesDarkHeroTopBar,
                        onSelect = ::navigateTo,
                    )
                }
                if (!usesDarkHeroTopBar) {
                    HorizontalDivider(thickness = colors.controlBorderWidthDp.dp, color = colors.lineHair)
                }
            }
        }
        if (usesDarkHeroTopBar) {
            ProvideDarkFieldGlacierColors(content = barBody)
        } else {
            barBody()
        }
    }

    val routeContent: @Composable (Modifier) -> Unit = { contentModifier ->
        Column(
            modifier = contentModifier
                .fillMaxSize()
                .background(colors.canvas),
        ) {
            // Operating-mode / safety banners (P0-01 Read-Only Demo, P0-05 Journal error)
            if (shellChrome.operatingMode == OperatingMode.DEMO_LOCKED) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .glacierTestTag("hpm.shell.demo-banner", "Read-Only Demo mode, signing permanently locked")
                        .background(colors.saffronWash)
                        .border(1.dp, colors.saffronInk)
                        .padding(horizontal = 12.dp, vertical = 6.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "Read-Only Demo \u2014 Signing Locked",
                        style = type.label,
                        color = colors.saffronInk,
                        modifier = Modifier.weight(1f),
                    )
                    OutlinedButton(
                        onClick = { repository.dispatch(AppCommand.ExitDemoMode) },
                        border = BorderStroke(1.dp, colors.saffronInk),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                        modifier = Modifier
                            .glacierMinTouchTarget()
                            .glacierTestTag("hpm.shell.exit-demo-btn", "Exit read-only demo"),
                    ) {
                        Text("Exit Demo", style = type.axisTick, color = colors.saffronInk)
                    }
                }
            } else if (shellChrome.operatingMode == OperatingMode.WATCH_ONLY) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .glacierTestTag("hpm.shell.watch-only-banner", "Watch-only mode, signing disabled")
                        .background(colors.signalWash)
                        .padding(horizontal = 12.dp, vertical = 6.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "Watch-Only (${shellChrome.watchOnlyAddress?.take(10) ?: "address"}\u2026) \u2014 Signing Disabled",
                        style = type.axisTick,
                        color = colors.signalInk,
                        modifier = Modifier.weight(1f),
                    )
                    OutlinedButton(
                        onClick = { repository.dispatch(AppCommand.SetOnboardingStage(OnboardingStage.WELCOME)) },
                        border = BorderStroke(1.dp, colors.signalInk),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                        modifier = Modifier.glacierMinTouchTarget(),
                    ) {
                        Text("Connect node", style = type.axisTick, color = colors.signalInk)
                    }
                }
            }

            journalError?.let { jErr ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .glacierTestTag("hpm.shell.journal-error-banner", "Signing journal error")
                        .background(colors.emberWash)
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "Signing journal fail-closed: $jErr",
                        style = type.axisTick,
                        color = colors.emberInk,
                    )
                }
            }

            shellChrome.statusBanner?.takeIf { it.isNotBlank() }?.let { notice ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(colors.signalWash)
                        .padding(horizontal = 12.dp, vertical = 6.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(notice, style = type.axisTick, color = colors.signalInk, modifier = Modifier.weight(1f))
                    OutlinedButton(
                        onClick = { repository.dispatch(AppCommand.ClearStatusBanner) },
                        border = BorderStroke(1.dp, colors.signalInk),
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                        modifier = Modifier.glacierMinTouchTarget(),
                    ) {
                        Text("Dismiss", style = type.axisTick, color = colors.signalInk)
                    }
                }
            }

            Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                when (shellChrome.activeRoute) {
                    AppRoute.REVIEW -> {
                        val reviewSlice by repository.review.collectAsStateWithLifecycle()
                        ReviewScreen(
                            slice = reviewSlice,
                            operatingMode = shellChrome.operatingMode,
                            pinnedBlockDisplay = pinnedBlockDisplay,
                            pinnedChainLabel = shellChrome.pinnedChainLabel,
                            privacyRedacted = isPrivacyRedacted,
                            localeTag = shellChrome.localeTag,
                            logExitGapPositionBps = repository::logExitGapPositionBps,
                            onOpenSigningHandoff = { signingViewModel.openSheet() },
                            onToggleHazardPreview = { repository.dispatch(AppCommand.ToggleHazardPreview) },
                            onSimulate = { repository.dispatch(AppCommand.SimulateReview) },
                            onDigestInputChange = { repository.dispatch(AppCommand.UpdateDigestInput(it)) },
                            onOpenStepInScore = { line ->
                                repository.dispatch(AppCommand.FocusScoreLine(line))
                                navigateTo(AppRoute.SCORE)
                            },
                            onOpenRailMap = { navigateTo(AppRoute.RAIL_MAP) },
                        )
                    }
                    AppRoute.RAIL_MAP -> {
                        val railSlice by repository.railMap.collectAsStateWithLifecycle()
                        RailMapScreen(
                            slice = railSlice,
                            onSelectStep = { repository.dispatch(AppCommand.SelectRailStep(it)) },
                        )
                    }
                    AppRoute.STRATA -> {
                        val strataSlice by repository.strata.collectAsStateWithLifecycle()
                        StrataScreen(
                            slice = strataSlice,
                            privacyRedacted = isPrivacyRedacted,
                            onToggleNode = { repository.dispatch(AppCommand.ToggleStrataNode(it)) },
                            onSelectNode = { repository.dispatch(AppCommand.SelectStrataNode(it)) },
                        )
                    }
                    AppRoute.FLEET -> {
                        val fleetSlice by repository.fleet.collectAsStateWithLifecycle()
                        FleetScreen(
                            slice = fleetSlice,
                            privacyRedacted = isPrivacyRedacted,
                            localeTag = shellChrome.localeTag,
                            logExitGapPositionBps = repository::logExitGapPositionBps,
                            onFilterChange = { q, chain, sort ->
                                repository.dispatch(AppCommand.UpdateFleetFilter(q, chain, sort))
                            },
                            onTogglePin = { repository.dispatch(AppCommand.ToggleFleetPin(it)) },
                            onInspectStrata = { posId ->
                                repository.dispatch(AppCommand.SelectStrataNode(posId))
                                navigateTo(AppRoute.STRATA)
                            },
                        )
                    }
                    AppRoute.HISTORY -> {
                        val historySlice by repository.history.collectAsStateWithLifecycle()
                        HistoryScreen(
                            slice = historySlice,
                            privacyRedacted = isPrivacyRedacted,
                            localeTag = shellChrome.localeTag,
                            onSelectPoint = { repository.dispatch(AppCommand.SelectHistoryPoint(it)) },
                            onQueryAddress = { repository.dispatch(AppCommand.QueryHistoryAddress(it)) },
                        )
                    }
                    AppRoute.SCORE -> {
                        val scoreSlice by repository.score.collectAsStateWithLifecycle()
                        ScoreScreen(
                            slice = scoreSlice,
                            onCompile = { repository.analyzeHclSync(scoreSlice.sourceHcl) },
                            onSimulate = {
                                repository.dispatch(AppCommand.SimulateReview)
                                navigateTo(AppRoute.REVIEW)
                            },
                            onOpenHpmLink = { showHpmLinkSheet = true },
                        )
                    }
                    AppRoute.SENTINEL -> {
                        val sentinelSlice by repository.sentinel.collectAsStateWithLifecycle()
                        val nowUnixMsFlow = remember(repository) {
                            repository.shell.map { it.nowUnixMs }.distinctUntilChanged()
                        }
                        val nowUnixMs by nowUnixMsFlow.collectAsStateWithLifecycle(initialValue = repository.shell.value.nowUnixMs)
                        val hbStatus = repository.evaluatePipelineHeartbeat(
                            sentinelSlice.pipelineHeartbeat,
                            nowUnixMs,
                        )
                        SentinelShieldScreen(
                            slice = sentinelSlice,
                            operatingMode = shellChrome.operatingMode,
                            nowUnixMs = nowUnixMs,
                            heartbeatStatus = hbStatus,
                            privacyRedacted = isPrivacyRedacted,
                            localeTag = shellChrome.localeTag,
                            notificationsPermissionGranted = notificationsPermissionGranted,
                            onRequestNotificationPermission = onRequestNotificationPermission,
                            onAcknowledge = { repository.dispatch(AppCommand.AcknowledgeSentinelAlert(it)) },
                            onResolveAlert = { repository.dispatch(AppCommand.ResolveSentinelAlert(it)) },
                            onSilence = { repository.dispatch(AppCommand.SilenceSentinelAlert(it, 60)) },
                            onPausePolicy = { policyId, posId ->
                                repository.dispatch(AppCommand.PauseSentinelPolicy(policyId, posId))
                            },
                            onToggleWakeOnHandled = {
                                repository.dispatch(AppCommand.ToggleWakeOnHandledGuardian)
                            },
                            onCheckHeartbeat = { silenceSecs ->
                                if (shellChrome.operatingMode == OperatingMode.DEMO_LOCKED) {
                                    repository.dispatch(AppCommand.SimulateHeartbeatSilence(silenceSecs))
                                } else {
                                    repository.dispatch(AppCommand.RefreshSnapshot)
                                }
                            },
                            onPrepareSentinelExit = { eventId ->
                                repository.dispatch(AppCommand.PrepareSentinelExit(eventId))
                            },
                        )
                    }
                    AppRoute.SAGAS -> {
                        val sagaSlice by repository.sagas.collectAsStateWithLifecycle()
                        val nowUnixMsFlow = remember(repository) {
                            repository.shell.map { it.nowUnixMs }.distinctUntilChanged()
                        }
                        val nowUnixMs by nowUnixMsFlow.collectAsStateWithLifecycle(initialValue = repository.shell.value.nowUnixMs)
                        SagaTrackerScreen(
                            slice = sagaSlice,
                            operatingMode = shellChrome.operatingMode,
                            nowUnixMs = nowUnixMs,
                            privacyRedacted = isPrivacyRedacted,
                            classifyHorizon = repository::classifySagaHorizon,
                            onAdvanceDemo = { repository.dispatch(AppCommand.AdvanceSagaDemo(it)) },
                            onSimulateReorg = { repository.dispatch(AppCommand.SimulateSagaReorg(it)) },
                            onResimulateWave1 = { repository.dispatch(AppCommand.ResimulateSagaWave1(it)) },
                            onTransitionOpStack = { id, phase ->
                                repository.dispatch(AppCommand.TransitionOpStackPhase(id, phase))
                            },
                            onPrepareWave1Review = { sagaId ->
                                repository.dispatch(AppCommand.PrepareSagaWave1Review(sagaId))
                            },
                        )
                    }
                }
            }
        }
    }

    BoxWithConstraints(
        modifier = Modifier
            .fillMaxSize()
            .semantics { testTagsAsResourceId = true },
    ) {
        val isExpanded = maxWidth >= 840.dp
        val isMedium = maxWidth in 600.dp..<840.dp

        when {
            isExpanded -> {
                PermanentNavigationDrawer(
                    drawerContent = {
                        PermanentDrawerSheet(
                            modifier = Modifier
                                .width(232.dp)
                                .border(colors.controlBorderWidthDp.dp, colors.lineHair)
                                .semantics {
                                    testTagsAsResourceId = true
                                    testTag = "hpm.shell.nav-sidebar"
                                },
                            drawerContainerColor = colors.chromeDrawerContainer,
                        ) {
                            Column(
                                modifier = Modifier
                                    .fillMaxHeight()
                                    .padding(vertical = 12.dp, horizontal = 8.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                                ) {
                                    GlacierBrandMark(size = 24.dp)
                                    Text("Glacier Ledger", style = type.title, color = colors.ink)
                                }
                                HorizontalDivider(color = colors.lineHair)
                                Spacer(modifier = Modifier.height(6.dp))
                                PrimaryDestination.entries.forEach { dest ->
                                    val selected = activeDest == dest
                                    NavigationDrawerItem(
                                        selected = selected,
                                        onClick = { navigateTo(dest.defaultRoute) },
                                        icon = {
                                            Icon(dest.icon, contentDescription = null, modifier = Modifier.size(18.dp))
                                        },
                                        label = { Text(dest.label, style = type.bodyMediumWeight) },
                                        colors = NavigationDrawerItemDefaults.colors(
                                            selectedContainerColor = colors.signalWash,
                                            selectedTextColor = colors.ink,
                                            selectedIconColor = colors.signalInk,
                                            unselectedTextColor = colors.ink2,
                                            unselectedIconColor = colors.ink2,
                                        ),
                                        modifier = Modifier
                                            .glacierMinTouchTarget()
                                            .glacierTestTag("hpm.shell.nav.${dest.id}", "Navigate to ${dest.label}"),
                                    )
                                }
                                Spacer(modifier = Modifier.weight(1f))
                                HorizontalDivider(color = colors.lineHair)
                                NavigationDrawerItem(
                                    selected = showSearchSheet,
                                    onClick = { showSearchSheet = true },
                                    icon = { Icon(GlacierIcons.NavSearch, contentDescription = null, modifier = Modifier.size(18.dp)) },
                                    label = { Text("Search & Settings", style = type.body) },
                                    modifier = Modifier
                                        .glacierMinTouchTarget()
                                        .glacierTestTag("hpm.shell.nav.search", "Open search and display preferences"),
                                )
                            }
                        }
                    },
                ) {
                    Scaffold(
                        containerColor = colors.canvas,
                        topBar = topBar,
                        snackbarHost = { SnackbarHost(snackbarHostState) },
                    ) { innerPadding ->
                        routeContent(Modifier.padding(innerPadding))
                    }
                }
            }

            isMedium -> {
                Row(modifier = Modifier.fillMaxSize()) {
                    NavigationRail(
                        containerColor = colors.chromeDrawerContainer,
                        contentColor = colors.ink,
                        modifier = Modifier.glacierTestTag("hpm.shell.nav-sidebar", "Navigation rail"),
                    ) {
                        PrimaryDestination.entries.forEach { dest ->
                            val selected = activeDest == dest
                            NavigationRailItem(
                                selected = selected,
                                onClick = { navigateTo(dest.defaultRoute) },
                                icon = { Icon(dest.icon, contentDescription = dest.label, modifier = Modifier.size(20.dp)) },
                                label = { Text(dest.label, style = type.axisTick) },
                                colors = NavigationRailItemDefaults.colors(
                                    selectedIconColor = colors.signalInk,
                                    selectedTextColor = colors.ink,
                                    indicatorColor = colors.signalWash,
                                    unselectedIconColor = colors.ink2,
                                    unselectedTextColor = colors.ink2,
                                ),
                                modifier = Modifier
                                    .glacierMinTouchTarget()
                                    .glacierTestTag("hpm.shell.nav.${dest.id}", "Navigate to ${dest.label}"),
                            )
                        }
                        Spacer(modifier = Modifier.weight(1f))
                        NavigationRailItem(
                            selected = showSearchSheet,
                            onClick = { showSearchSheet = true },
                            icon = { Icon(GlacierIcons.NavSearch, contentDescription = "Search", modifier = Modifier.size(20.dp)) },
                            label = { Text("Search", style = type.axisTick) },
                            colors = NavigationRailItemDefaults.colors(
                                selectedIconColor = colors.signalInk,
                                selectedTextColor = colors.ink,
                                indicatorColor = colors.signalWash,
                                unselectedIconColor = colors.ink2,
                                unselectedTextColor = colors.ink2,
                            ),
                            modifier = Modifier
                                .glacierMinTouchTarget()
                                .glacierTestTag("hpm.shell.nav.search", "Search and settings"),
                        )
                    }
                    VerticalDivider(thickness = colors.controlBorderWidthDp.dp, color = colors.lineHair)
                    Scaffold(
                        containerColor = colors.canvas,
                        topBar = topBar,
                        snackbarHost = { SnackbarHost(snackbarHostState) },
                        modifier = Modifier.weight(1f),
                    ) { innerPadding ->
                        routeContent(Modifier.padding(innerPadding))
                    }
                }
            }

            else -> {
                Scaffold(
                    containerColor = colors.canvas,
                    topBar = topBar,
                    snackbarHost = { SnackbarHost(snackbarHostState) },
                    bottomBar = {
                        Column {
                            HorizontalDivider(thickness = colors.controlBorderWidthDp.dp, color = colors.lineHair)
                            NavigationBar(
                                containerColor = colors.chromeBarContainer,
                                contentColor = colors.ink,
                                modifier = Modifier.glacierTestTag("hpm.shell.tab-bar", "Bottom navigation bar"),
                            ) {
                                PrimaryDestination.entries.forEach { dest ->
                                    val selected = !showSearchSheet && activeDest == dest
                                    NavigationBarItem(
                                        selected = selected,
                                        onClick = {
                                            showSearchSheet = false
                                            navigateTo(dest.defaultRoute)
                                        },
                                        icon = { Icon(dest.icon, contentDescription = null, modifier = Modifier.size(20.dp)) },
                                        label = { Text(dest.label, style = type.axisTick) },
                                        colors = NavigationBarItemDefaults.colors(
                                            selectedIconColor = colors.signalInk,
                                            selectedTextColor = colors.ink,
                                            indicatorColor = colors.signalWash,
                                            unselectedIconColor = colors.ink2,
                                            unselectedTextColor = colors.ink2,
                                        ),
                                        modifier = Modifier
                                            .glacierMinTouchTarget()
                                            .glacierTestTag("hpm.shell.tab.${dest.id}", "${dest.label} tab"),
                                    )
                                }
                                NavigationBarItem(
                                    selected = showSearchSheet,
                                    onClick = { showSearchSheet = true },
                                    icon = { Icon(GlacierIcons.NavSearch, contentDescription = null, modifier = Modifier.size(20.dp)) },
                                    label = { Text("Search", style = type.axisTick) },
                                    colors = NavigationBarItemDefaults.colors(
                                        selectedIconColor = colors.signalInk,
                                        selectedTextColor = colors.ink,
                                        indicatorColor = colors.signalWash,
                                        unselectedIconColor = colors.ink2,
                                        unselectedTextColor = colors.ink2,
                                    ),
                                    modifier = Modifier
                                        .glacierMinTouchTarget()
                                        .glacierTestTag("hpm.shell.tab.search", "Search and settings tab"),
                                )
                            }
                        }
                    },
                ) { innerPadding ->
                    routeContent(Modifier.padding(innerPadding))
                }
            }
        }
    }

    if (showSearchSheet) {
        SearchAndSettingsSheetHost(
            repository = repository,
            onNavigateRoute = { route ->
                showSearchSheet = false
                navigateTo(route)
            },
            onOpenHpmLink = {
                showSearchSheet = false
                showHpmLinkSheet = true
            },
            onOpenOnboarding = {
                showSearchSheet = false
                repository.dispatch(AppCommand.SetOnboardingStage(OnboardingStage.WELCOME))
            },
            onDismiss = { showSearchSheet = false },
        )
    }

    if (isSigningSheetOpen) {
        SigningHandoffSheetHost(
            repository = repository,
            signingViewModel = signingViewModel,
            privacyRedacted = isPrivacyRedacted,
            onDismiss = { signingViewModel.closeSheet() },
        )
    }

    if (showHpmLinkSheet) {
        HpmLinkSheetHost(
            repository = repository,
            markPairedOnConfirm = false,
            onDismiss = { showHpmLinkSheet = false },
        )
    }
}

/**
 * Leaf TopAppBar block-pin subscriber: isolates 1 Hz `snapshotPin.ageSeconds` ticks so the
 * surrounding [GlacierAppShell], `Scaffold`, and active screen never recompose on clock ticks.
 */
@Composable
private fun LiveSnapshotPinPill(
    repository: HpmCoreRepository,
    isOffline: Boolean,
    onDarkField: Boolean,
) {
    val initial = remember(repository) {
        val s = repository.shell.value
        s.snapshotPin to s.localeTag
    }
    val pinFlow = remember(repository) {
        repository.shell.map { it.snapshotPin to it.localeTag }.distinctUntilChanged()
    }
    val (pin, localeTag) = pinFlow.collectAsStateWithLifecycle(initialValue = initial).value
    val pinnedBlockDisplay = remember(pin.blockNumber, localeTag) {
        GlacierAmountFormatter.formatBlockNumber(pin.blockNumber, localeTag)
    }
    SnapshotPinPill(
        chainLabel = pin.chainLabel,
        blockNumberDisplay = pinnedBlockDisplay,
        ageSeconds = pin.ageSeconds,
        isOffline = isOffline,
        isRefreshing = pin.isRefreshing,
        onDarkField = onDarkField,
        onClick = { repository.dispatch(AppCommand.RefreshSnapshot) },
    )
}

@Composable
private fun SearchAndSettingsSheetHost(
    repository: HpmCoreRepository,
    onNavigateRoute: (AppRoute) -> Unit,
    onOpenHpmLink: () -> Unit,
    onOpenOnboarding: () -> Unit,
    onDismiss: () -> Unit,
) {
    val shell by repository.shell.collectAsStateWithLifecycle()
    val fleet by repository.fleet.collectAsStateWithLifecycle()
    SearchAndSettingsSheet(
        shell = shell,
        positions = fleet.rows,
        backendKind = repository.backendKind,
        onNavigateRoute = onNavigateRoute,
        onOpenHpmLink = onOpenHpmLink,
        onOpenOnboarding = onOpenOnboarding,
        onCommand = repository::dispatch,
        onDismiss = onDismiss,
    )
}

@Composable
private fun SigningHandoffSheetHost(
    repository: HpmCoreRepository,
    signingViewModel: SigningHandoffViewModel,
    privacyRedacted: Boolean,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val review by repository.review.collectAsStateWithLifecycle()
    val handoff by repository.handoff.collectAsStateWithLifecycle()
    val nowUnixMsFlow = remember(repository) {
        repository.shell.map { it.nowUnixMs }.distinctUntilChanged()
    }
    val nowUnixMs by nowUnixMsFlow.collectAsStateWithLifecycle(initialValue = repository.shell.value.nowUnixMs)
    SigningHandoffSheet(
        review = review,
        handoff = handoff,
        nowUnixMs = nowUnixMs,
        privacyRedacted = privacyRedacted,
        onSelectWallet = { wallet, transport -> signingViewModel.selectWallet(wallet, transport) },
        onUpdateDigestInput = { typed -> repository.dispatch(AppCommand.UpdateDigestInput(typed)) },
        onInitiateHandoff = { wallet, transport -> signingViewModel.initiateHandoff(wallet, transport) },
        onRequestReconciliation = { id -> signingViewModel.requestReconciliation(id) },
        onReplaceAtSameNonce = { id -> signingViewModel.replaceAtSameNonce(id) },
        onShareCoSignerBrief = { brief -> signingViewModel.shareCoSignerBrief(context, brief) },
        onClearIntent = { signingViewModel.clearActiveIntent() },
        onDismiss = onDismiss,
    )
}

@Composable
private fun HpmLinkSheetHost(
    repository: HpmCoreRepository,
    markPairedOnConfirm: Boolean,
    onDismiss: () -> Unit,
) {
    val sessionsFlow = remember(repository) {
        repository.shell.map { it.hpmLinkSessions }.distinctUntilChanged()
    }
    val sessions by sessionsFlow.collectAsStateWithLifecycle(initialValue = repository.shell.value.hpmLinkSessions)
    val nowUnixMsFlow = remember(repository) {
        repository.shell.map { it.nowUnixMs }.distinctUntilChanged()
    }
    val nowUnixMs by nowUnixMsFlow.collectAsStateWithLifecycle(initialValue = repository.shell.value.nowUnixMs)
    HpmLinkSheet(
        sessions = sessions,
        nowUnixMs = nowUnixMs,
        onDeriveVisualSas = repository::deriveHpmLinkSas,
        onPairFromQr = { peerName, platform, host, port, sas6, qrJson, responderPkHex ->
            repository.dispatch(
                AppCommand.RegisterHpmLinkPeer(
                    peerName = peerName,
                    platform = platform,
                    host = host,
                    port = port,
                    sasCode6 = sas6,
                    qrJson = qrJson,
                    responderPkHex = responderPkHex,
                ),
            )
        },
        onConfirmSas = { id ->
            repository.dispatch(AppCommand.ConfirmHpmLinkSas(id))
            if (markPairedOnConfirm) {
                repository.dispatch(AppCommand.SetOnboardingStage(OnboardingStage.PAIRED_READY))
            }
        },
        onRevokeSession = { id, code -> repository.dispatch(AppCommand.RejectHpmLinkTamper(id, code)) },
        onDismiss = onDismiss,
    )
}

/**
 * Calm zero-pill underline bar matching `ui-v3` top navigation (`review-1440.png` / `fleet-1440.png`).
 */
@Composable
private fun SubRouteUnderlineBar(
    routes: List<AppRoute>,
    activeRoute: AppRoute,
    onDarkField: Boolean,
    onSelect: (AppRoute) -> Unit,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val activeFg = if (onDarkField) colors.onGlacierField else colors.ink
    val inactiveFg = if (onDarkField) colors.onGlacierField.copy(alpha = 0.62f) else colors.ink2
    val indicatorColor = when {
        onDarkField && colors.isHostDark -> colors.glacier
        onDarkField -> colors.onGlacierField
        else -> colors.signalInk
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp),
        horizontalArrangement = Arrangement.spacedBy(20.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        routes.forEach { route ->
            val selected = route == activeRoute
            Column(
                modifier = Modifier
                    .glacierMinTouchTarget(minHeight = 48.dp)
                    .clickable { onSelect(route) }
                    .glacierTestTag("hpm.shell.subtab.${route.pathHost}", "Switch to ${route.label}")
                    .padding(horizontal = 4.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center,
            ) {
                Text(
                    text = route.label,
                    style = type.label.copy(fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium),
                    color = if (selected) activeFg else inactiveFg,
                )
                Spacer(modifier = Modifier.height(4.dp))
                Box(
                    modifier = Modifier
                        .width(36.dp)
                        .height(2.dp)
                        .background(if (selected) indicatorColor else Color.Transparent),
                )
            }
        }
    }
}

/**
 * Global Search & Display Preferences sheet replacing the legacy buried `More` dumping ground.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SearchAndSettingsSheet(
    shell: ShellSlice,
    positions: List<FleetPositionRow>,
    backendKind: String,
    onNavigateRoute: (AppRoute) -> Unit,
    onOpenHpmLink: () -> Unit,
    onOpenOnboarding: () -> Unit,
    onCommand: (AppCommand) -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val spacing = LocalGlacierSpacing.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var query by remember { mutableStateOf("") }
    val qTrim = query.trim()

    val matchingRoutes = remember(qTrim) {
        if (qTrim.isEmpty()) {
            AppRoute.entries
        } else {
            AppRoute.entries.filter {
                containsQueryIgnoreCase(it.label, qTrim) || containsQueryIgnoreCase(it.pathHost, qTrim)
            }
        }
    }
    val positionSearch = remember(positions) { PositionSearch(positions) }
    val matchingPositions = remember(qTrim, positionSearch) { positionSearch.find(qTrim) }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = colors.surface,
        contentColor = colors.ink,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .glacierTestTag("hpm.search.sheet", "Global search and display settings")
                .padding(horizontal = spacing.md, vertical = spacing.xs),
            verticalArrangement = Arrangement.spacedBy(spacing.md),
        ) {
            Text("Search & Display", style = type.pageTitle, color = colors.ink)

            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                label = { Text("Jump to surface, position, protocol, or chain\u2026") },
                singleLine = true,
                modifier = Modifier
                    .fillMaxWidth()
                    .glacierTestTag("hpm.search.input", "Global search input"),
            )

            if (matchingPositions.isNotEmpty()) {
                Text("Positions", style = type.label, color = colors.ink3)
                matchingPositions.forEach { row ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .glacierMinTouchTarget()
                            .clickable {
                                onCommand(AppCommand.UpdateFleetFilter(query = row.label))
                                onNavigateRoute(AppRoute.FLEET)
                            }
                            .padding(vertical = 8.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(row.label, style = type.bodyMediumWeight, color = colors.ink)
                            Text("${row.protocol} \u00b7 ${row.chainLabel}", style = type.axisTick, color = colors.ink3)
                        }
                        Text("${row.exitGapBps} bps", style = type.hash, color = colors.ink2)
                    }
                    HorizontalDivider(color = colors.lineHair)
                }
            }

            Text("Surfaces", style = type.label, color = colors.ink3)
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                matchingRoutes.forEach { route ->
                    OutlinedButton(
                        onClick = { onNavigateRoute(route) },
                        border = BorderStroke(
                            if (shell.activeRoute == route) 1.5.dp else 1.dp,
                            if (shell.activeRoute == route) colors.signalInk else colors.lineHair,
                        ),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                        modifier = Modifier
                            .glacierMinTouchTarget()
                            .glacierTestTag("hpm.search.open.${route.pathHost}", "Open ${route.label}"),
                    ) {
                        Text(route.label, style = type.label, color = colors.ink)
                    }
                }
            }

            HorizontalDivider(color = colors.lineHair)

            // Appearance, Contrast, CVD+, Locale & Connectivity
            Text("Appearance & Accessibility", style = type.title, color = colors.ink)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                ThemePreference.entries.forEach { pref ->
                    val sel = shell.themeMode == pref
                    OutlinedButton(
                        onClick = { onCommand(AppCommand.SetTheme(pref)) },
                        border = BorderStroke(if (sel) 1.5.dp else 1.dp, if (sel) colors.signalInk else colors.lineHair),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                        modifier = Modifier
                            .glacierMinTouchTarget()
                            .glacierTestTag("hpm.settings.theme.${pref.name.lowercase()}", pref.name),
                    ) {
                        Text(pref.name.lowercase().replaceFirstChar { it.uppercase() }, style = type.label, color = colors.ink)
                    }
                }
            }

            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                val hc = shell.contrastMode == ContrastPreference.MORE
                val cvd = shell.cvdMode == CvdPreference.PLUS
                OutlinedButton(
                    onClick = {
                        onCommand(AppCommand.SetContrast(if (hc) ContrastPreference.STANDARD else ContrastPreference.MORE))
                    },
                    border = BorderStroke(if (hc) 1.5.dp else 1.dp, if (hc) colors.signalInk else colors.lineHair),
                    modifier = Modifier
                        .glacierMinTouchTarget()
                        .glacierTestTag("hpm.settings.contrast.more", "Toggle high contrast"),
                ) {
                    Text(if (hc) "High contrast: On" else "High contrast: Off", style = type.label, color = colors.ink)
                }
                OutlinedButton(
                    onClick = {
                        onCommand(AppCommand.SetCvd(if (cvd) CvdPreference.OFF else CvdPreference.PLUS))
                    },
                    border = BorderStroke(if (cvd) 1.5.dp else 1.dp, if (cvd) colors.signalInk else colors.lineHair),
                    modifier = Modifier
                        .glacierMinTouchTarget()
                        .glacierTestTag("hpm.settings.cvd.plus", "Toggle CVD+ mode"),
                ) {
                    Text(if (cvd) "CVD+: On" else "CVD+: Off", style = type.label, color = colors.ink)
                }
                OutlinedButton(
                    onClick = {
                        onCommand(AppCommand.SetLocale(if (shell.localeTag == "en-US") "de-CH" else "en-US"))
                    },
                    border = BorderStroke(1.dp, colors.lineHair),
                    modifier = Modifier.glacierMinTouchTarget(),
                ) {
                    Text("Locale: ${shell.localeTag}", style = type.label, color = colors.ink)
                }
            }

            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = onOpenHpmLink,
                    border = BorderStroke(1.dp, colors.lineControl),
                    modifier = Modifier.glacierMinTouchTarget(),
                ) {
                    Text("HPM-LINK/1 (${shell.hpmLinkSessions.size})", style = type.label, color = colors.ink)
                }
                OutlinedButton(
                    onClick = onOpenOnboarding,
                    border = BorderStroke(1.dp, colors.lineHair),
                    modifier = Modifier
                        .glacierMinTouchTarget()
                        .glacierTestTag("hpm.settings.open-onboarding-btn", "Open first-run setup"),
                ) {
                    Text("Node / setup flow", style = type.label, color = colors.ink2)
                }
                when (shell.operatingMode) {
                    OperatingMode.DEMO_LOCKED -> {
                        OutlinedButton(
                            onClick = {
                                onDismiss()
                                onCommand(AppCommand.ExitDemoMode)
                            },
                            border = BorderStroke(1.dp, colors.saffronInk),
                            modifier = Modifier.glacierMinTouchTarget(),
                        ) {
                            Text("Exit Demo", style = type.label, color = colors.saffronInk)
                        }
                        val isOff = shell.connectivity == ConnectivityState.OFFLINE_503
                        OutlinedButton(
                            onClick = {
                                onCommand(AppCommand.SetConnectivity(if (isOff) ConnectivityState.ONLINE else ConnectivityState.OFFLINE_503))
                            },
                            border = BorderStroke(1.dp, if (isOff) colors.garnetInk else colors.lineHair),
                            modifier = Modifier.glacierMinTouchTarget(),
                        ) {
                            Text(if (isOff) "Go online" else "Test offline lock", style = type.label, color = if (isOff) colors.garnetInk else colors.ink2)
                        }
                    }
                    OperatingMode.LIVE -> {
                        OutlinedButton(
                            onClick = {
                                onDismiss()
                                onCommand(AppCommand.DisconnectBackend("Operator disconnected"))
                            },
                            border = BorderStroke(1.dp, colors.emberInk),
                            modifier = Modifier.glacierMinTouchTarget(),
                        ) {
                            Text("Disconnect node", style = type.label, color = colors.emberInk)
                        }
                    }
                    else -> Unit
                }
            }

            Text(
                text = "${shell.operatingMode.label} \u00b7 Bridge $backendKind \u00b7 ${shell.backendEndpointLabel} \u00b7 Zero custody (INV-CLI-06)",
                style = type.axisTick,
                color = colors.ink3,
            )
            Spacer(modifier = Modifier.height(spacing.lg))
        }
    }
}
