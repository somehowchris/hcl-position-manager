import { coSignerBrief, deadline, firstTx, type Candidate } from "./model";
import { Desk, ExitAmount, Icon, Ledger, SafeFields } from "./parts";

export function CoSignerBrief({ option }: Candidate) {
  const editorial = option === "A";
  const compact = option === "C";
  return (
    <Desk section="Co-signer brief" width={editorial ? "wide" : "medium"}>
      <article className="ho-paper ho-stack ho-brief" data-option={option}>
        {editorial && (
          <header className="ho-issue">
            <div className="ho-between ho-kicker"><span>Safe / Treasury</span><span>Proposal № {firstTx.nonce}</span></div>
            <h1 className="studio-type-verdict">Base exit <em className="studio-type-editorial">brief</em></h1>
          </header>
        )}
        {option === "B" && (
          <header className="ho-between studio-field ho-card-head">
            <h1 className="ho-inline"><Icon name="safe" size={22} />Verify in Safe</h1>
            <span>Base · {firstTx.chain_id}</span>
          </header>
        )}
        {compact && (
          <header className="ho-executive">
            <div className="ho-between">
              <h1>Base treasury exit</h1><span className="ho-kicker">Safe / {firstTx.nonce}</span>
            </div>
            <p>Both Safe owners must approve the exit. Check each field in Safe.</p>
            <div className="ho-between">
              <span className="ho-note">Simulated Solo exit</span>
              <strong className="studio-type-figure"><ExitAmount /></strong>
            </div>
          </header>
        )}
        <div className={editorial ? "ho-brief-grid" : "ho-stack"}>
          {!compact && <section className="ho-stack">
            <div>
              <p className="ho-note">Simulated Solo exit</p>
              <div className="studio-type-figure-xl"><ExitAmount /></div>
            </div>
            <p>{coSignerBrief.plain_summary} Both Safe owners must approve. Compare the recipient, nonce, operation and hash before signing externally.</p>
            <div className="ho-deadline">
              <strong>Co-signing deadline</strong>
              <p>{deadline}</p>
            </div>
          </section>}
          <section className="ho-stack">
            {!compact && <h2>Safe verification</h2>}
            <SafeFields expiresAt={compact ? deadline : undefined} />
            <details>
              <summary>EIP-712 verification hashes</summary>
              <Ledger rows={[["Domain hash", coSignerBrief.domain_hash], ["Message hash", coSignerBrief.message_hash]]} />
            </details>
          </section>
        </div>
        <footer className="ho-between">
          <strong>Reject the prompt if any field differs.</strong>
          <button type="button" onClick={() => window.print()}><Icon name="print" />Print brief</button>
        </footer>
      </article>
    </Desk>
  );
}
