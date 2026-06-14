import { PrismaClient } from "@prisma/client";

// One shared Prisma client. In dev, hang it off globalThis so Next's hot-reload
// doesn't spawn a new connection per edit. The DB is a single local SQLite file
// (prisma/dev.db) that only ever holds ciphertext — see prisma/schema.prisma.
const globalForPrisma = globalThis as unknown as { prisma?: PrismaClient };

export const prisma =
  globalForPrisma.prisma ??
  new PrismaClient({
    // Tests/e2e can point this at a throwaway file; unset → schema default.
    ...(process.env.DATABASE_URL ? { datasourceUrl: process.env.DATABASE_URL } : {}),
    log: process.env.NODE_ENV === "development" ? ["warn", "error"] : ["error"],
  });

if (process.env.NODE_ENV !== "production") globalForPrisma.prisma = prisma;
