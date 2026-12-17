package dev.hpm.glacier.signing

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.createSavedStateHandle
import androidx.lifecycle.viewmodel.CreationExtras
import dev.hpm.glacier.bridge.AppCommand
import dev.hpm.glacier.bridge.CoSignerBrief
import dev.hpm.glacier.bridge.ExternalWalletKind
import dev.hpm.glacier.bridge.HpmCoreRepository
import dev.hpm.glacier.bridge.SigningHandoffSlice
import dev.hpm.glacier.bridge.SigningIntent
import dev.hpm.glacier.bridge.SigningReconciler
import dev.hpm.glacier.bridge.SigningTransportKind
import kotlinx.coroutines.flow.StateFlow

/** Result of attempting to open an external wallet app (`P0-10`). */
sealed interface WalletLaunchResult {
    data object Launched : WalletLaunchResult
    data class Failed(val reason: String) : WalletLaunchResult
}

/**
 * Tier-3 External-Wallet Signing Handoff ViewModel (`SPEC-17 §2.3`, `NAT-004`).
 *
 * Survives Android process death & OEM background kills via:
 * 1. Two-phase durable write-ahead journal commit BEFORE launching any external wallet Intent (`P0-05`).
 * 2. Strict package-bound external wallet launch reporting failures via [WalletLaunchResult.Failed] (`P0-10`).
 * 3. Automatic on-chain nonce reconciliation hook on `ON_RESUME` for ANY unresolved pending intent (`P0-04`).
 *
 * Strictly ZERO private-key custody (`INV-CLI-06`).
 */
class SigningHandoffViewModel(
    private val savedStateHandle: SavedStateHandle,
    private val repository: HpmCoreRepository,
) : ViewModel() {

    val handoffState: StateFlow<SigningHandoffSlice> = repository.handoff

    val activeSavedIntentId: String?
        get() = savedStateHandle.get<String>(KEY_ACTIVE_INTENT_ID)

    val isSheetOpen: StateFlow<Boolean> = savedStateHandle.getStateFlow(KEY_SHEET_OPEN, false)

    fun openSheet() {
        savedStateHandle[KEY_SHEET_OPEN] = true
        repository.dispatch(AppCommand.SetSigningSheetVisibility(open = true))
    }

    fun closeSheet() {
        if (!repository.handoff.value.canDismiss) {
            return
        }
        savedStateHandle[KEY_SHEET_OPEN] = false
        repository.dispatch(AppCommand.SetSigningSheetVisibility(open = false))
    }

    fun selectWallet(wallet: ExternalWalletKind, transport: SigningTransportKind) {
        repository.dispatch(AppCommand.SelectSigningWallet(wallet, transport))
    }

    /**
     * Initiates Phase-1 durable write-ahead journal commit BEFORE launching external wallet.
     * Refuses launch if `ExportAuthorization` is locked or an unresolved intent already exists.
     */
    fun initiateHandoff(wallet: ExternalWalletKind, transport: SigningTransportKind) {
        val result = repository.dispatchImmediate(AppCommand.InitiateSigningHandoff(wallet, transport))
        val created = repository.handoff.value.activeIntent
        if (created != null && result.revision > 0L) {
            savedStateHandle[KEY_ACTIVE_INTENT_ID] = created.intentId
        }
    }

    /**
     * Dispatches honest on-chain nonce reconciliation (`P0-04`) without fabricating any evidence.
     */
    fun requestReconciliation(intentId: String) {
        repository.dispatch(AppCommand.RequestSigningReconciliation(intentId))
    }

    /**
     * Handles `hpm://sign-return?intent=<id>&status=rejected|submitted&txHash=...` callback URI.
     * Strictly validates [intentId] against the active / journaled intent so forged callbacks are ignored.
     */
    fun handleWalletReturnUri(uri: Uri) {
        val active = repository.handoff.value.activeIntent
        val callbackIntentId = uri.getQueryParameter("intent")?.trim()?.takeIf { it.isNotEmpty() }
        val resolvedId = when {
            callbackIntentId != null && active != null && callbackIntentId == active.intentId -> callbackIntentId
            callbackIntentId != null && active == null && runCatching { repository.journalStore.loadIntent(callbackIntentId) }.getOrNull() != null -> callbackIntentId
            callbackIntentId == null && active != null -> active.intentId
            else -> return
        }
        val status = uri.getQueryParameter("status").orEmpty()
        val txHash = uri.getQueryParameter("txHash")?.takeIf { it.isNotBlank() }
        val rejected = status.equals("rejected", ignoreCase = true) ||
            uri.getQueryParameter("code") == "4001"

        savedStateHandle[KEY_ACTIVE_INTENT_ID] = resolvedId
        savedStateHandle[KEY_SHEET_OPEN] = true
        repository.dispatchImmediate(
            AppCommand.WalletReturnCallback(
                intentId = resolvedId,
                rejected = rejected,
                returnedTxHash = txHash,
            ),
        )
    }

    /**
     * Called from `MainActivity` on `ON_RESUME`. Checks any unresolved pending intent in state
     * or durable journal independently of transient SavedState flags and requests honest on-chain
     * nonce reconciliation via `HpmEffectCoordinator` (`NAT-004`).
     */
    fun onActivityResumed() {
        val active = repository.handoff.value.activeIntent
        if (active != null && active.status.blocksNewExport()) {
            savedStateHandle[KEY_ACTIVE_INTENT_ID] = active.intentId
            savedStateHandle[KEY_SHEET_OPEN] = true
            repository.dispatch(AppCommand.RequestSigningReconciliation(active.intentId))
        }
    }

    /** Prepares deterministic same-nonce replacement superseding an unexecuted multi-sig or stuck tx. */
    fun replaceAtSameNonce(intentId: String) {
        repository.dispatchImmediate(AppCommand.ReplaceAtSameNonce(intentId))
    }

    /** Shares a zero-custody plain-text [CoSignerBrief] via standard Android share sheet. */
    fun shareCoSignerBrief(context: Context, brief: CoSignerBrief): Boolean {
        val sendIntent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "Glacier Safe Co-Signer Brief (Nonce #${brief.fixedNonce})")
            putExtra(Intent.EXTRA_TEXT, brief.toShareableText())
        }
        val chooser = Intent.createChooser(sendIntent, "Share co-signer brief").apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return runCatching {
            context.startActivity(chooser)
            true
        }.getOrDefault(false)
    }

    fun canSafelyRetry(intent: SigningIntent?): Boolean =
        intent != null && SigningReconciler.canSafelyRetry(intent)

    fun clearActiveIntent() {
        if (!repository.handoff.value.canDismiss) return
        savedStateHandle.remove<String>(KEY_ACTIVE_INTENT_ID)
        repository.dispatchImmediate(AppCommand.ClearSigningIntent)
    }

    /**
     * Launches the selected external wallet app via package-bound Android `ACTION_VIEW` deep link
     * (`P0-10`). NEVER silently strips package binding to open an unrelated wallet app; returns
     * [WalletLaunchResult.Failed] on `ActivityNotFoundException` so core transitions cleanly.
     */
    fun launchExternalWalletIntent(
        context: Context,
        wallet: ExternalWalletKind,
        uriString: String,
    ): WalletLaunchResult {
        if (wallet.packageName.isBlank()) {
            return WalletLaunchResult.Failed(
                "${wallet.displayName} uses air-gap QR rather than Android Intent deep links.",
            )
        }
        val viewIntent = Intent(Intent.ACTION_VIEW, Uri.parse(uriString)).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            setPackage(wallet.packageName)
        }
        return try {
            context.startActivity(viewIntent)
            WalletLaunchResult.Launched
        } catch (_: ActivityNotFoundException) {
            WalletLaunchResult.Failed(
                "${wallet.displayName} (${wallet.packageName}) is not installed on this device.",
            )
        } catch (err: Exception) {
            WalletLaunchResult.Failed(
                "Could not launch ${wallet.displayName}: ${err.message ?: "launch rejected"}",
            )
        }
    }

    companion object {
        const val KEY_ACTIVE_INTENT_ID = "hpm_active_signing_intent_id"
        const val KEY_SHEET_OPEN = "hpm_signing_sheet_open"

        fun factory(repository: HpmCoreRepository): ViewModelProvider.Factory =
            object : ViewModelProvider.Factory {
                @Suppress("UNCHECKED_CAST")
                override fun <T : ViewModel> create(modelClass: Class<T>, extras: CreationExtras): T {
                    val savedStateHandle = extras.createSavedStateHandle()
                    return SigningHandoffViewModel(savedStateHandle, repository) as T
                }
            }
    }
}
