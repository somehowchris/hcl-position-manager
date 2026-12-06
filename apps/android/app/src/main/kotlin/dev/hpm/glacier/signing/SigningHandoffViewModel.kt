package dev.hpm.glacier.signing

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
import dev.hpm.glacier.bridge.NonceObservation
import dev.hpm.glacier.bridge.SigningHandoffSlice
import dev.hpm.glacier.bridge.SigningIntent
import dev.hpm.glacier.bridge.SigningIntentStatus
import dev.hpm.glacier.bridge.SigningReconciler
import dev.hpm.glacier.bridge.SigningTransportKind
import kotlinx.coroutines.flow.StateFlow

/**
 * Tier-3 External-Wallet Signing Handoff ViewModel (`SPEC-17 §2.3`, `NAT-004`).
 *
 * Survives Android process death & OEM background kills via:
 * 1. Persisting [KEY_ACTIVE_INTENT_ID] in [SavedStateHandle].
 * 2. Write-ahead durable `SigningIntentJournal` commit BEFORE launching any external wallet Intent.
 * 3. Automatic on-chain nonce reconciliation hook on `ON_RESUME` preventing double-broadcast.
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
    }

    fun closeSheet() {
        savedStateHandle[KEY_SHEET_OPEN] = false
    }

    fun selectWallet(wallet: ExternalWalletKind, transport: SigningTransportKind) {
        repository.dispatch(AppCommand.SelectSigningWallet(wallet, transport))
    }

    /**
     * Initiates durable write-ahead journal commit BEFORE launching external wallet.
     * Refuses launch if `SignGateState` is locked or an un-reconciled intent already exists.
     */
    fun initiateHandoff(wallet: ExternalWalletKind, transport: SigningTransportKind) {
        val result = repository.dispatchImmediate(AppCommand.InitiateSigningHandoff(wallet, transport))
        val created = repository.handoff.value.activeIntent
        if (created != null && result.revision > 0L) {
            savedStateHandle[KEY_ACTIVE_INTENT_ID] = created.intentId
            savedStateHandle[KEY_AWAITING_WALLET_RETURN] = true
        }
    }

    /**
     * Handles `hpm://sign-return?intent=<id>&status=rejected|submitted&txHash=...` callback URI.
     */
    fun handleWalletReturnUri(uri: Uri) {
        val intentId = uri.getQueryParameter("intent")
            ?: activeSavedIntentId
            ?: repository.handoff.value.activeIntent?.intentId
            ?: return
        val status = uri.getQueryParameter("status").orEmpty()
        val txHash = uri.getQueryParameter("txHash")?.takeIf { it.isNotBlank() }
        val rejected = status.equals("rejected", ignoreCase = true) ||
            uri.getQueryParameter("code") == "4001"

        savedStateHandle[KEY_ACTIVE_INTENT_ID] = intentId
        savedStateHandle[KEY_SHEET_OPEN] = true
        repository.dispatchImmediate(
            AppCommand.WalletReturnCallback(
                intentId = intentId,
                rejected = rejected,
                returnedTxHash = txHash,
            ),
        )
    }

    /**
     * Called from `MainActivity` on `ON_RESUME`. Hydrates any surviving pending intent from
     * [SavedStateHandle] / durable journal and transitions it to `RECONCILING_ON_CHAIN`
     * so no second signing prompt can open before `erpc` nonce verification (`NAT-004`).
     */
    fun onActivityResumed() {
        val intentId = activeSavedIntentId
            ?: repository.handoff.value.activeIntent?.intentId
            ?: return
        val stored = repository.journalStore.loadIntent(intentId)
            ?: repository.handoff.value.activeIntent?.takeIf { it.intentId == intentId }
            ?: return

        val awaitingReturn = savedStateHandle.get<Boolean>(KEY_AWAITING_WALLET_RETURN) == true
        if (awaitingReturn && stored.status == SigningIntentStatus.HANDED_OFF_TO_EXTERNAL_WALLET) {
            savedStateHandle[KEY_AWAITING_WALLET_RETURN] = false
            savedStateHandle[KEY_SHEET_OPEN] = true
            repository.dispatchImmediate(
                AppCommand.WalletReturnCallback(
                    intentId = stored.intentId,
                    rejected = false,
                    returnedTxHash = null,
                ),
            )
        }
    }

    /** Applies an eRPC nonce / receipt observation via `SigningReconciler`. */
    fun reconcileWithObservation(
        intentId: String,
        observation: NonceObservation,
    ) {
        repository.dispatchImmediate(AppCommand.ReconcileSigningIntent(intentId, observation))
    }

    /** Records observed Safe multi-sig co-signer signature progress (`CollectingSignatures` / `ThresholdMet`). */
    fun recordMultisigProgress(
        intentId: String,
        signedCount: Int,
        threshold: Int,
        signerLabel: String = "Co-signer",
        signerShort: String = "0xA1b2\u20269f0E",
    ) {
        repository.dispatchImmediate(
            AppCommand.RecordMultisigProgress(
                intentId = intentId,
                signedCount = signedCount,
                threshold = threshold,
                signerLabel = signerLabel,
                signerShort = signerShort,
            ),
        )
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
        savedStateHandle.remove<String>(KEY_ACTIVE_INTENT_ID)
        savedStateHandle[KEY_AWAITING_WALLET_RETURN] = false
        repository.dispatchImmediate(AppCommand.ClearSigningIntent)
    }

    /**
     * Launches the external wallet app via Android `ACTION_VIEW` deep link without throwing
     * if the target wallet is not installed on an emulator or test device.
     */
    fun launchExternalWalletIntent(context: Context, wallet: ExternalWalletKind, uriString: String): Boolean {
        val viewIntent = Intent(Intent.ACTION_VIEW, Uri.parse(uriString)).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            if (wallet.packageName.isNotBlank()) {
                setPackage(wallet.packageName)
            }
        }
        return runCatching {
            if (viewIntent.resolveActivity(context.packageManager) != null) {
                context.startActivity(viewIntent)
                true
            } else {
                // Retry without explicit package constraint for generic WalletConnect handlers
                val genericIntent = Intent(Intent.ACTION_VIEW, Uri.parse(uriString)).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                if (genericIntent.resolveActivity(context.packageManager) != null) {
                    context.startActivity(genericIntent)
                    true
                } else {
                    false
                }
            }
        }.getOrDefault(false)
    }

    companion object {
        const val KEY_ACTIVE_INTENT_ID = "hpm_active_signing_intent_id"
        const val KEY_AWAITING_WALLET_RETURN = "hpm_awaiting_wallet_return"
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
