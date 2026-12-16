// The two tracks of the site and their chapters, in reading order.

const base = import.meta.env.BASE_URL.replace(/\/$/, "");

/** A link to a page of this site, whatever path the site is served from. */
export const url = (path: string) => `${base}${path}`;

export type Chapter = { path: string; title: string; summary: string };
export type Track = { id: "lms" | "vault"; title: string; summary: string; chapters: Chapter[] };

export const lms: Track = {
  id: "lms",
  title: "How LMS works",
  summary: "A signature scheme built from nothing but a hash function.",
  chapters: [
    {
      path: "/lms/",
      title: "Signing with a hash function",
      summary: "Why hashes are a safer base than elliptic curves, and how a chain of them signs one digit.",
    },
    {
      path: "/lms/one-time-signatures/",
      title: "One-time signatures",
      summary: "51 chains sign a whole message, and why they can do it only once.",
    },
    {
      path: "/lms/merkle-tree/",
      title: "Many signatures from one key",
      summary: "A Merkle tree turns 32 one-time keys into a single 48-byte public key.",
    },
  ],
};

export const vault: Track = {
  id: "vault",
  title: "How the vault works",
  summary: "A Stacks contract that asks for an LMS signature before it lets anything out.",
  chapters: [
    {
      path: "/vault/",
      title: "A second lock",
      summary: "What the vault protects against, and what happens in each call.",
    },
    {
      path: "/vault/leaves/",
      title: "Keys and leaves",
      summary: "How the contract makes sure each one-time key is accepted only once.",
    },
    {
      path: "/vault/messages/",
      title: "What a signature covers",
      summary: "The fields in each signed message, and the replay each one stops.",
    },
    {
      path: "/vault/key-derivation/",
      title: "From seed phrase to tree",
      summary: "How a wallet gets a vault's key from the seed phrase it already has.",
    },
    {
      path: "/vault/reference/",
      title: "Reference",
      summary: "Contracts, results, costs and limits.",
    },
  ],
};

export const tracks = [lms, vault];
