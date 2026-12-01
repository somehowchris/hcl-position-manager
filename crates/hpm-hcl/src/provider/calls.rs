//! Resolves a provider call before any observation or transaction can run.

use alloy_json_abi::StateMutability;
use hpm_domain::{Chain, ContractId, DiagCode, Diagnostic, SourceSpan};

use super::{CallNamespace, ProviderNamespaces, contract_ref, error, required_attr, string};
use crate::ast::{AstArena, BlockKind, BlockNode, ExprId, ExprKind};
use crate::contracts::ContractSource;
use crate::recipe::{self, Env, Namespace, Node, RecipeExpr, RecipeType, Slot, TypedExpr};

/// The verification a later observation or execution pass must perform at its pinned block.
#[expect(clippy::exhaustive_enums, reason = "closed provider code pin grammar")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProviderPin {
    /// Manifest deployment, including its proxy rules.
    Manifest(ContractId),
    /// Exact minimal proxy of this manifest deployment.
    CloneOf(ContractId),
    /// Earlier pinned read that supplies the target address or its containing tuple.
    AttestedBy(TypedExpr),
    /// Base B20 precompile with the chain's pinned fork rules.
    B20,
    /// Commit the observed code identity. Use only for a strategy-declared address or asset.
    Observed,
}

/// Typed call site and the verification required before its target may be used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderCall {
    /// Provider namespace name.
    pub namespace: String,
    /// Exact ABI overload and typed arguments.
    pub call: TypedExpr,
    /// Dynamic interface target, if applicable.
    pub target: Option<TypedExpr>,
    /// Code verification required by this call.
    pub pin: ProviderPin,
}

impl ProviderNamespaces {
    /// Type-checks a provider read, quote, verify or write call.
    ///
    /// Supply an environment built with [`Self::recipe_env`], with the resource's fields and
    /// already resolved reads and variables filled in for this call site.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic for wrong chains, ill-typed arguments, incompatible ABI overloads,
    /// missing or invalid code pins, and non-view reads without explicit static evaluation.
    pub fn compile_call(
        &self,
        arena: &AstArena,
        block: &BlockNode,
        chain: Chain,
        env: &Env,
    ) -> Result<ProviderCall, Diagnostic> {
        let expression = recipe::lower(arena, required_attr(arena, block, "call")?)?;
        let RecipeExpr::Call {
            namespace, span, ..
        } = &expression
        else {
            return Err(error(
                DiagCode::E3102,
                expression.span(),
                "provider call requires namespace::function(...)",
            ));
        };
        let resolved = self.resolve(namespace, chain, *span)?;
        let abi = Namespace::from_abi(resolved.abi());
        let call = recipe::typecheck_with_abi(&expression, env, namespace, &abi)?;
        check_mutability(arena, block, &call)?;
        let (target, pin) = self.compile_target(arena, block, chain, env, resolved)?;
        Ok(ProviderCall {
            namespace: String::from(namespace),
            call,
            target,
            pin,
        })
    }

    fn compile_target(
        &self,
        arena: &AstArena,
        block: &BlockNode,
        chain: Chain,
        env: &Env,
        resolved: CallNamespace<'_>,
    ) -> Result<(Option<TypedExpr>, ProviderPin), Diagnostic> {
        let target = arena.find_attr(block, "target");
        let pin = arena.find_attr(block, "pin");
        let missing = || {
            error(
                DiagCode::E3102,
                block.ident_span,
                "interface calls require both target and pin",
            )
        };
        match resolved {
            CallNamespace::Contract(contract) => {
                if target.is_some() || pin.is_some() {
                    return Err(error(
                        DiagCode::E3102,
                        block.ident_span,
                        "static contract or deployment already has a manifest target and pin",
                    ));
                }
                let ContractSource::VerifiedHash { contract_id, .. } = &contract.source else {
                    return Err(error(
                        DiagCode::E3106,
                        block.ident_span,
                        "static target is absent from the contract manifest",
                    ));
                };
                Ok((None, ProviderPin::Manifest(contract_id.clone())))
            }
            CallNamespace::Interface { .. } => {
                let target = target.ok_or_else(&missing)?;
                let pin = pin.ok_or_else(missing)?;
                let target = recipe::typecheck(&recipe::lower(arena, target.value)?, env)?;
                if !matches!(target.ty, RecipeType::Address(_)) {
                    return Err(error(
                        DiagCode::E3102,
                        target.span,
                        "interface target must be an address",
                    ));
                }
                let pin = self.compile_pin(arena, pin.value, chain, env, &target)?;
                Ok((Some(target), pin))
            }
        }
    }

    fn compile_pin(
        &self,
        arena: &AstArena,
        id: ExprId,
        chain: Chain,
        env: &Env,
        target: &TypedExpr,
    ) -> Result<ProviderPin, Diagnostic> {
        let expr = arena.get_expr(id).ok_or_else(|| invalid_pin(target.span))?;
        let ExprKind::FuncCall {
            ns: None,
            name,
            args,
            ..
        } = expr.kind
        else {
            return Err(invalid_pin(expr.span));
        };
        let args = arena.expr_list(args);
        match (arena.resolve(name), args) {
            (Some("manifest" | "clone_of"), [arg]) => {
                let alias = contract_ref(arena, *arg).ok_or_else(|| invalid_pin(expr.span))?;
                let contract_id = self.local_contract_id(alias, chain, expr.span)?;
                if arena.resolve(name) == Some("manifest") {
                    Ok(ProviderPin::Manifest(contract_id))
                } else {
                    Ok(ProviderPin::CloneOf(contract_id))
                }
            }
            (Some("attested_by"), [arg]) => {
                let witness = recipe::typecheck(&recipe::lower(arena, *arg)?, env)?;
                let Some(witness_read) = read_root(&witness) else {
                    return Err(invalid_pin(witness.span));
                };
                if read_root(target) != Some(witness_read) {
                    return Err(error(
                        DiagCode::E3102,
                        target.span,
                        "attested target must come from the named read",
                    ));
                }
                Ok(ProviderPin::AttestedBy(witness))
            }
            (Some("precompile"), [arg]) => {
                let (name, span) = string(arena, *arg, expr.span)?;
                if name == "b20" && chain == Chain::Base {
                    Ok(ProviderPin::B20)
                } else {
                    Err(error(
                        DiagCode::E3102,
                        span,
                        "b20 is only available on Base",
                    ))
                }
            }
            (Some("observed"), []) => Ok(ProviderPin::Observed),
            _ => Err(invalid_pin(expr.span)),
        }
    }
}

fn read_root(mut expr: &TypedExpr) -> Option<&str> {
    loop {
        match &expr.node {
            Node::Slot(Slot::Read(name)) => return Some(name),
            Node::Field { base, .. } | Node::Index { base, .. } => expr = base,
            _ => return None,
        }
    }
}

fn invalid_pin(span: SourceSpan) -> Diagnostic {
    error(
        DiagCode::E3102,
        span,
        "expected manifest, clone_of, attested_by, precompile or observed pin",
    )
}

fn check_mutability(
    arena: &AstArena,
    block: &BlockNode,
    call: &TypedExpr,
) -> Result<(), Diagnostic> {
    let Node::Call { function, .. } = &call.node else {
        return Err(error(
            DiagCode::E3102,
            call.span,
            "expected an ABI call site",
        ));
    };
    match block.kind {
        BlockKind::Call => return Ok(()),
        BlockKind::ReadV2 | BlockKind::Quote | BlockKind::Verify => {}
        _ => {
            return Err(error(
                DiagCode::E3102,
                block.ident_span,
                "unexpected provider call block",
            ));
        }
    }
    let treat_as_static = match arena
        .find_attr(block, "static")
        .and_then(|attr| arena.get_expr(attr.value))
    {
        Some(expr) => match expr.kind {
            ExprKind::Bool(value) => value,
            _ => {
                return Err(error(
                    DiagCode::E3104,
                    expr.span,
                    "static must be a boolean",
                ));
            }
        },
        None => false,
    };
    if matches!(
        function.mutability,
        StateMutability::Pure | StateMutability::View
    ) || treat_as_static
    {
        Ok(())
    } else {
        Err(error(
            DiagCode::E3104,
            call.span,
            "non-view read requires static = true",
        ))
    }
}
