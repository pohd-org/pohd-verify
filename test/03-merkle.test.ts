import { describe, expect, it } from "vitest";
import { toHex } from "../src/bytes.js";
import { consistencyProof, inclusionProof, leafHash, rootOf, verifyConsistency, verifyInclusion } from "../src/merkle.js";
import { hex } from "./helpers.js";

/**
 * The RFC 6962 reference test vectors, the same ones pohd-log tests with: the
 * leaf inputs and tree roots published with the Certificate Transparency
 * reference implementation.
 */
const LEAVES_HEX = ["", "00", "10", "2021", "3031", "40414243", "5051525354555657"];
const ROOTS_HEX = [
  "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
  "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
  "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
  "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
  "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
  "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
  "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
];

describe("3. Merkle tree, RFC 6962", () => {
  it("gives the known roots, verifies 7 inclusion proofs and every consistency proof", () => {
    const leaves = LEAVES_HEX.map((leaf) => leafHash(hex(leaf)));
    ROOTS_HEX.forEach((root, i) => expect(toHex(rootOf(leaves, i + 1))).toBe(root));
    const root7 = rootOf(leaves, 7);

    let verified = 0;
    for (let index = 0; index < 7; index += 1) {
      const path = inclusionProof(leaves, index, 7);
      expect(verifyInclusion(leaves[index]!, index, 7, path, root7)).toBe(true);
      expect(verifyInclusion(leaves[(index + 1) % 7]!, index, 7, path, root7)).toBe(false);
      expect(verifyInclusion(leaves[index]!, index, 7, path.slice(1), root7)).toBe(false);
      verified += 1;
    }
    expect(verified).toBe(7);
    expect(verifyInclusion(leaves[0]!, 7, 7, [], root7)).toBe(false);

    const root3 = rootOf(leaves, 3);
    const proof = consistencyProof(leaves, 3, 7);
    expect(verifyConsistency(3, 7, root3, root7, proof)).toBe(true);
    expect(verifyConsistency(3, 7, rootOf(leaves, 2), root7, proof)).toBe(false);
    for (let from = 1; from <= 7; from += 1) {
      for (let to = from; to <= 7; to += 1) {
        expect(verifyConsistency(from, to, rootOf(leaves, from), rootOf(leaves, to), consistencyProof(leaves, from, to))).toBe(true);
      }
    }
  });
});
