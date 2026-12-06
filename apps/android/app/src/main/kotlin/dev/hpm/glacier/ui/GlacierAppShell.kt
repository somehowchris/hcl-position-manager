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
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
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
import dev.hpm.glacier.bridge.AppCommand
import dev.hpm.glacier.bridge.AppEffect
import dev.hpm.glacier.bridge.AppRoute
import dev.hpm.glacier.bridge.ConnectivityState
import dev.hpm.glacier.bridge.ContrastPreference
import dev.hpm.glacier.bridge.CvdPreference
import dev.hpm.glacier.bridge.FleetPositionRow
import dev.hpm.glacier.bridge.HpmCoreRepository
import dev.hpm.glacier.bridge.OnboardingStage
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

/**
 * Adaptive Material 3 Expressive shell supporting phone (`NavigationBar`), foldable/tablet
 * (`NavigationRail`), and expanded tablet (`PermanentNavigationDrawer`) (`SPEC-16 §5.2.5`).
 *
 * - Unified **4 primary destinations + Search** (zero buried `More` dumping ground!).
 * - **Single bottom dock** on Review (zero stacked floating pill bars!).
 * - **Calm zero-pill top bar** (`<= 4` items: Brand, Snapshot Pin, Privacy toggle, Preferences/Search)
 *   seamlessly matching dark `glacierField` above Review & Fleet panoramas (`ui-v3`).
 * - **First-run `<60s` Onboarding** shown when `onboardingStage` is `WELCOME`, `WATCH_ONLY_ADDRESS`,
 *   or `DISCOVERING_LOCAL_NODE` — never a cold `HPM-API-OFFLINE` wall!
 * - Exposes `testTagsAsResourceId = true` at the root for `uiautomator` / `AndroidEmulatorDriver`.
 */
@Composable
fun GlacierAppShell(
    repository: HpmCoreRepository,
    signingViewModel: SigningHandoffViewModel,
    isSigningSheetOpen: Boolean,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val context = LocalContext.current
    val shell by repository.shell.collectAsStateWithLifecycle()
    val review by repository.review.collectAsStateWithLifecycle()
    val fleet by repository.fleet.collectAsStateWithLifecycle()
    val handoff by repository.handoff.collectAsStateWithLifecycle()

    var showSearchSheet by rememberSaveable { mutableStateOf(false) }
    var showHpmLinkSheet by rememberSaveable { mutableStateOf(false) }
    val snackbarHostState = remember { SnackbarHostState() }

    LaunchedEffect(repository) {
        repository.effects.collect { effect ->
            if (effect is AppEffect.ToastNotice) {
                snackbarHostState.showSnackbar(effect.message)
            }
        }
    }

    // First-run <60s onboarding overlay (never opens to cold HPM-API-OFFLINE wall!)
    val showOnboarding = shell.onboardingStage == OnboardingStage.WELCOME ||
        shell.onboardingStage == OnboardingStage.WATCH_ONLY_ADDRESS ||
        shell.onboardingStage == OnboardingStage.DISCOVERING_LOCAL_NODE

    if (showOnboarding) {
        Box(modifier = Modifier.fillMaxSize().semantics { testTagsAsResourceId = true }) {
            OnboardingScreen(
                stage = shell.onboardingStage,
                onEnterDemoPortfolio = {
                    repository.dispatch(AppCommand.SetOnboardingStage(OnboardingStage.DEMO_PORTFOLIO))
                },
                onWatchOnlyAddress = { addr ->
                    repository.dispatch(AppCommand.SetWatchOnlyAddress(addr))
                },
                onStageChange = { stage ->
                    repository.dispatch(AppCommand.SetOnboardingStage(stage))
                },
                onOpenQrPairing = { showHpmLinkSheet = true },
                onPeerDiscovered = { name, host, port, sas ->
                    repository.dispatch(AppCommand.RegisterHpmLinkPeer(name, "Desktop LAN Peer", host, port, sas))
                },
            )
        }
        if (showHpmLinkSheet) {
            HpmLinkSheet(
                sessions = shell.hpmLinkSessions,
                expectedDigestHex = review.unsignedTx.approvalDigestHex,
                onPeerDiscovered = { name, platform, host, port, sas ->
                    repository.dispatch(AppCommand.RegisterHpmLinkPeer(name, platform, host, port, sas))
                },
                onConfirmSas = { id ->
                    repository.dispatch(AppCommand.ConfirmHpmLinkSas(id))
                    repository.dispatch(AppCommand.SetOnboardingStage(OnboardingStage.PAIRED_READY))
                },
                onTamperRejected = { id, code -> repository.dispatch(AppCommand.RejectHpmLinkTamper(id, code)) },
                onVerifyEnvelope = { key, env, digest -> repository.verifyHpmLinkEnvelope(key, env, digest) },
                onOpenSigningSheet = {
                    showHpmLinkSheet = false
                    repository.dispatch(AppCommand.SetOnboardingStage(OnboardingStage.PAIRED_READY))
                    signingViewModel.openSheet()
                },
                onDismiss = { showHpmLinkSheet = false },
            )
        }
        return
    }

    // Predictive Back navigation: close search sheet or step cleanly back to Review Desk
    BackHandler(enabled = showSearchSheet || shell.activeRoute != AppRoute.REVIEW) {
        if (showSearchSheet) {
            showSearchSheet = false
        } else {
            repository.dispatch(AppCommand.Navigate(AppRoute.REVIEW))
        }
    }

    val isPrivacyRedacted = shell.privacyMode == PrivacyMode.REDACTED
    val isOffline = shell.connectivity == ConnectivityState.OFFLINE_503
    val activeDest = PrimaryDestination.forRoute(shell.activeRoute)
    val usesDarkHeroTopBar = (shell.activeRoute == AppRoute.REVIEW && review.hazard == null) ||
        shell.activeRoute == AppRoute.FLEET
    val topBarBg = if (usesDarkHeroTopBar) colors.glacierField else colors.chromeBarContainer
    val topBarFg = if (usesDarkHeroTopBar) colors.onGlacierField else colors.ink
    val pinnedBlockDisplay = GlacierAmountFormatter.formatBlockNumber(
        shell.snapshotPin.blockNumber,
        shell.localeTag,
    )

    // Calm zero-pill top bar (<= 4 items: Brand, Snapshot Pin, Privacy toggle, Continuity)
    // Uses ProvideDarkFieldGlacierColors over dark glacierField so semantic pin inks pass AAA in Light mode!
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
                        SnapshotPinPill(
                            chainLabel = shell.snapshotPin.chainLabel,
                            blockNumberDisplay = pinnedBlockDisplay,
                            ageSeconds = shell.snapshotPin.ageSeconds,
                            isOffline = isOffline,
                            isRefreshing = shell.snapshotPin.isRefreshing,
                            onDarkField = usesDarkHeroTopBar,
                            onClick = { repository.dispatch(AppCommand.RefreshSnapshot) },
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
                // Zero-pill editorial underline sub-route switcher for grouped destinations
                if (activeDest.routes.size > 1) {
                    SubRouteUnderlineBar(
                        routes = activeDest.routes,
                        activeRoute = shell.activeRoute,
                        onDarkField = usesDarkHeroTopBar,
                        onSelect = { repository.dispatch(AppCommand.Navigate(it)) },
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
        Box(
            modifier = contentModifier
                .fillMaxSize()
                .background(colors.canvas),
        ) {
            when (shell.activeRoute) {
                AppRoute.REVIEW -> {
                    val reviewSlice by repository.review.collectAsStateWithLifecycle()
                    ReviewScreen(
                        slice = reviewSlice,
                        pinnedBlockDisplay = pinnedBlockDisplay,
                        pinnedChainLabel = shell.snapshotPin.chainLabel,
                        privacyRedacted = isPrivacyRedacted,
                        localeTag = shell.localeTag,
                        logExitGapPositionBps = repository::logExitGapPositionBps,
                        onOpenSigningHandoff = { signingViewModel.openSheet() },
                        onToggleHazardPreview = { repository.dispatch(AppCommand.ToggleHazardPreview) },
                        onSimulate = { repository.dispatch(AppCommand.SimulateReview) },
                        onDigestInputChange = { repository.dispatch(AppCommand.UpdateDigestInput(it)) },
                        onOpenStepInScore = { line -> repository.dispatch(AppCommand.FocusScoreLine(line)) },
                        onOpenRailMap = { repository.dispatch(AppCommand.Navigate(AppRoute.RAIL_MAP)) },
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
                    )
                }
                AppRoute.FLEET -> {
                    val fleetSlice by repository.fleet.collectAsStateWithLifecycle()
                    FleetScreen(
                        slice = fleetSlice,
                        privacyRedacted = isPrivacyRedacted,
                        localeTag = shell.localeTag,
                        logExitGapPositionBps = repository::logExitGapPositionBps,
                        onFilterChange = { q, chain, sort ->
                            repository.dispatch(AppCommand.UpdateFleetFilter(q, chain, sort))
                        },
                        onTogglePin = { repository.dispatch(AppCommand.ToggleFleetPin(it)) },
                        onInspectStrata = { repository.dispatch(AppCommand.Navigate(AppRoute.STRATA)) },
                    )
                }
                AppRoute.HISTORY -> {
                    val historySlice by repository.history.collectAsStateWithLifecycle()
                    HistoryScreen(
                        slice = historySlice,
                        privacyRedacted = isPrivacyRedacted,
                        localeTag = shell.localeTag,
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
                            repository.dispatch(AppCommand.Navigate(AppRoute.REVIEW))
                        },
                        onOpenHpmLink = { showHpmLinkSheet = true },
                    )
                }
                AppRoute.SENTINEL -> {
                    val sentinelSlice by repository.sentinel.collectAsStateWithLifecycle()
                    val hbStatus = repository.evaluatePipelineHeartbeat(
                        sentinelSlice.pipelineHeartbeat,
                        shell.nowUnixMs,
                    )
                    SentinelShieldScreen(
                        slice = sentinelSlice,
                        nowUnixMs = shell.nowUnixMs,
                        heartbeatStatus = hbStatus,
                        privacyRedacted = isPrivacyRedacted,
                        localeTag = shell.localeTag,
                        onAcknowledge = { repository.dispatch(AppCommand.AcknowledgeSentinelAlert(it)) },
                        onSilence = { repository.dispatch(AppCommand.SilenceSentinelAlert(it, 60)) },
                        onPausePolicy = { policyId, posId ->
                            repository.dispatch(AppCommand.PauseSentinelPolicy(policyId, posId))
                        },
                        onToggleWakeOnHandled = {
                            repository.dispatch(AppCommand.ToggleWakeOnHandledGuardian)
                        },
                        onCheckHeartbeat = { silenceSecs ->
                            repository.dispatch(AppCommand.SimulateHeartbeatSilence(silenceSecs))
                        },
                        onOpenReviewUnwind = {
                            repository.dispatch(AppCommand.Navigate(AppRoute.REVIEW))
                            signingViewModel.openSheet()
                        },
                    )
                }
                AppRoute.SAGAS -> {
                    val sagaSlice by repository.sagas.collectAsStateWithLifecycle()
                    SagaTrackerScreen(
                        slice = sagaSlice,
                        nowUnixMs = shell.nowUnixMs,
                        privacyRedacted = isPrivacyRedacted,
                        classifyHorizon = repository::classifySagaHorizon,
                        onAdvanceDemo = { repository.dispatch(AppCommand.AdvanceSagaDemo(it)) },
                        onSimulateReorg = { repository.dispatch(AppCommand.SimulateSagaReorg(it)) },
                        onResimulateWave1 = { repository.dispatch(AppCommand.ResimulateSagaWave1(it)) },
                        onTransitionOpStack = { id, phase ->
                            repository.dispatch(AppCommand.TransitionOpStackPhase(id, phase))
                        },
                        onApproveWave1 = {
                            repository.dispatch(AppCommand.Navigate(AppRoute.REVIEW))
                            signingViewModel.openSheet()
                        },
                    )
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
                                        onClick = {
                                            repository.dispatch(AppCommand.Navigate(dest.defaultRoute))
                                        },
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
                                onClick = { repository.dispatch(AppCommand.Navigate(dest.defaultRoute)) },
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
                // Single bottom dock (zero stacked floating bars above NavigationBar!)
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
                                            repository.dispatch(AppCommand.Navigate(dest.defaultRoute))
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
        SearchAndSettingsSheet(
            shell = shell,
            positions = fleet.rows,
            backendKind = repository.backendKind,
            onNavigateRoute = { route ->
                showSearchSheet = false
                repository.dispatch(AppCommand.Navigate(route))
            },
            onOpenHpmLink = {
                showSearchSheet = false
                showHpmLinkSheet = true
            },
            onOpenOnboarding = {
                showSearchSheet = false
                repository.dispatch(AppCommand.SetOnboardingStage(OnboardingStage.WELCOME))
            },
            onCommand = repository::dispatch,
            onDismiss = { showSearchSheet = false },
        )
    }

    if (isSigningSheetOpen) {
        SigningHandoffSheet(
            review = review,
            handoff = handoff,
            nowUnixMs = shell.nowUnixMs,
            onSelectWallet = { wallet, transport -> signingViewModel.selectWallet(wallet, transport) },
            onInitiateHandoff = { wallet, transport -> signingViewModel.initiateHandoff(wallet, transport) },
            onReconcile = { id, obs -> signingViewModel.reconcileWithObservation(id, obs) },
            onRecordMultisigProgress = { id, signed, threshold, label, signerShort ->
                signingViewModel.recordMultisigProgress(id, signed, threshold, label, signerShort)
            },
            onReplaceAtSameNonce = { id -> signingViewModel.replaceAtSameNonce(id) },
            onShareCoSignerBrief = { brief -> signingViewModel.shareCoSignerBrief(context, brief) },
            onClearIntent = { signingViewModel.clearActiveIntent() },
            onDismiss = { signingViewModel.closeSheet() },
        )
    }

    if (showHpmLinkSheet) {
        HpmLinkSheet(
            sessions = shell.hpmLinkSessions,
            expectedDigestHex = review.unsignedTx.approvalDigestHex,
            onPeerDiscovered = { name, platform, host, port, sas ->
                repository.dispatch(AppCommand.RegisterHpmLinkPeer(name, platform, host, port, sas))
            },
            onConfirmSas = { id -> repository.dispatch(AppCommand.ConfirmHpmLinkSas(id)) },
            onTamperRejected = { id, code -> repository.dispatch(AppCommand.RejectHpmLinkTamper(id, code)) },
            onVerifyEnvelope = { key, env, digest -> repository.verifyHpmLinkEnvelope(key, env, digest) },
            onOpenSigningSheet = {
                showHpmLinkSheet = false
                signingViewModel.openSheet()
            },
            onDismiss = { showHpmLinkSheet = false },
        )
    }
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
    val q = query.trim().lowercase()

    val matchingRoutes = remember(q) {
        AppRoute.entries.filter { q.isEmpty() || it.label.lowercase().contains(q) || it.pathHost.contains(q) }
    }
    val matchingPositions = remember(q, positions) {
        if (q.isEmpty()) emptyList() else positions.filter {
            it.label.lowercase().contains(q) || it.protocol.lowercase().contains(q) || it.chainLabel.lowercase().contains(q)
        }
    }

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
                matchingPositions.take(5).forEach { row ->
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

            Text(
                text = "Bridge $backendKind \u00b7 ${shell.backendEndpointLabel} \u00b7 Zero custody (INV-CLI-06)",
                style = type.axisTick,
                color = colors.ink3,
            )
            Spacer(modifier = Modifier.height(spacing.lg))
        }
    }
}
