// The extensions that limit what is issued below a CA, as OpenSSL 3.5 writes them for node-openssl-cert3's config:
// nameConstraints, policyConstraints and inhibitAnyPolicy (RFC 5280 4.2.1.10, 4.2.1.11 and 4.2.1.14). One writer each,
// for signing and for the reader's check that a typed value gives the bytes it read (ADR 0006 decision 4).
import type { NameConstraint, ParsedNameConstraint } from 'node-pki-schema';
import { element, elementOf, integer, sequence } from './der-writer.ts';
import type { WriteName } from './general-names.ts';
import { integerContent } from './parse/der.ts';

/** The subtrees of a nameConstraints, a signing option's or a parse result's; a list left out isn't written */
interface Subtrees<C> {
  permitted?: readonly C[];
  excluded?: readonly C[];
}

/**
 * NameConstraints: [0] permitted, then [1] excluded, each list in the order given with its duplicates kept. A
 * GeneralSubtree holds its base alone: OpenSSL writes no minimum (0 is the default) and no maximum. `base` writes the
 * GeneralName of the constraint `at` this place under the extension, such as permitted[0].
 */
export function nameConstraintsDer<C extends NameConstraint | ParsedNameConstraint>(
  { permitted, excluded }: Subtrees<C>,
  base: WriteName<C>,
): Uint8Array {
  const subtrees = (tag: number, list: string, constraints: readonly C[] | undefined): Uint8Array[] =>
    constraints === undefined
      ? []
      : [
          elementOf(
            tag,
            constraints.map((constraint, i) => sequence(base(constraint, `${list}[${i}]`))),
          ),
        ];
  return sequence(...subtrees(0xa0, 'permitted', permitted), ...subtrees(0xa1, 'excluded', excluded));
}

/** PolicyConstraints: [0] requireExplicitPolicy, then [1] inhibitPolicyMapping, each an INTEGER's content in its tag */
export function policyConstraintsDer({
  requireExplicitPolicy,
  inhibitPolicyMapping,
}: {
  requireExplicitPolicy?: number;
  inhibitPolicyMapping?: number;
}): Uint8Array {
  const field = (tag: number, value: number | undefined): Uint8Array[] =>
    value === undefined ? [] : [element(tag, integerContent(value))];
  return sequence(...field(0x80, requireExplicitPolicy), ...field(0x81, inhibitPolicyMapping));
}

/** InhibitAnyPolicy: the INTEGER skipCerts */
export const inhibitAnyPolicyDer = ({ skipCerts }: { skipCerts: number }): Uint8Array => integer(skipCerts);
