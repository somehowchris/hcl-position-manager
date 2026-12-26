import { coSignerBrief, deadline, firstTx, type Candidate } from "./model";
import { Desk, ExitAmount, Icon, Ledger, SafeFields } from "./parts";

export function CoSignerBrief({ option }: Candidate) {
  const editorial = option === "A";
  const compact = option === "C";
  return (
    <Desk section="Co-signer brief" width={editorial ? "wide" : "medium"}
      context={option === "B" && <span className="ho-context">Base · Proposal № {firstTx.nonce}</span>}>
      <article className="ho-paper ho-stack ho-brief" data-option={option}>
        {editorial && (
          <header className="ho-issue">
            <div className="ho-between ho-kicker"><span>Safe / Treasury</span><span>Proposal № {firstTx.nonce}</span></div>
            <h1 className="studio-type-verdict">Base exit <em className="studio-type-editorial">brief</em></h1>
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
          {!compact && <section className="ho-stack ho-brief-intro">
            <div>
              <p className="ho-note">Simulated Solo exit</p>
              <div className="studio-type-figure-xl"><ExitAmount /></div>
            </div>
            <div className="ho-instructions">
              <strong>Both Safe owners must approve.</strong>
              <p>Compare the recipient, nonce, operation and hashes in Safe.</p>
            </div>
            <div className="ho-deadline">
              <strong className="ho-inline"><Icon name="clock" size={16} />Co-signing deadline</strong>
              <p>{deadline}</p>
            </div>
          </section>}
          <section className="ho-stack ho-brief-fields">
            {editorial && <h2>Safe verification</h2>}
            {option === "B" && <h1 className="ho-inline"><Icon name="safe" size={22} />Verify in Safe</h1>}
            <SafeFields expiresAt={compact ? deadline : undefined} />
            <h2 className="studio-type-title">EIP-712 verification hashes</h2>
            <Ledger rows={[["Domain hash", coSignerBrief.domain_hash], ["Message hash", coSignerBrief.message_hash]]} />
          </section>
        </div>
        <footer className="ho-between">
          <strong>Reject any mismatch.</strong>
          <button type="button" onClick={() => window.print()}><Icon name="print" />Print brief</button>
        </footer>
      </article>
    </Desk>
  );
}
