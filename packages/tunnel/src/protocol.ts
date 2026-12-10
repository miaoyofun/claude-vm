import { z } from 'zod/v3';

export const TunnelRpcMethodSchema = z.enum([
  'session.ping',
  'project.listMounts',
  'project.listDir',
  'project.stat',
  'project.readFile',
  'project.writeFile',
  'project.exec',
]);
export type TunnelRpcMethod = z.infer<typeof TunnelRpcMethodSchema>;

export const TunnelHelloFrameSchema = z.object({
  type: z.literal('hello'),
  sessionId: z.string().min(1).max(128),
  token: z.string().min(1).max(512).optional(),
  timestamp: z.string().datetime(),
});
export type TunnelHelloFrame = z.infer<typeof TunnelHelloFrameSchema>;

export const TunnelHelloAckFrameSchema = z.object({
  type: z.literal('hello_ack'),
  sessionId: z.string().min(1).max(128),
  serverTime: z.string().datetime(),
});
export type TunnelHelloAckFrame = z.infer<typeof TunnelHelloAckFrameSchema>;

export const TunnelRpcRequestFrameSchema = z.object({
  type: z.literal('rpc_request'),
  id: z.string().min(1).max(128),
  method: TunnelRpcMethodSchema,
  params: z.record(z.string(), z.unknown()).default({}),
});
export type TunnelRpcRequestFrame = z.infer<typeof TunnelRpcRequestFrameSchema>;

export const TunnelRpcSuccessFrameSchema = z.object({
  type: z.literal('rpc_response'),
  id: z.string().min(1).max(128),
  ok: z.literal(true),
  result: z.unknown(),
});

export const TunnelRpcErrorFrameSchema = z.object({
  type: z.literal('rpc_response'),
  id: z.string().min(1).max(128),
  ok: z.literal(false),
  error: z.object({
    code: z.string().min(1).max(64),
    message: z.string().max(4096),
  }),
});

export const TunnelRpcResponseFrameSchema = z.discriminatedUnion('ok', [
  TunnelRpcSuccessFrameSchema,
  TunnelRpcErrorFrameSchema,
]);
export type TunnelRpcResponseFrame = z.infer<typeof TunnelRpcResponseFrameSchema>;

export const TunnelFrameSchema = z.union([
  TunnelHelloFrameSchema,
  TunnelHelloAckFrameSchema,
  TunnelRpcRequestFrameSchema,
  TunnelRpcResponseFrameSchema,
]);
export type TunnelFrame = z.infer<typeof TunnelFrameSchema>;

export const ProjectListDirParamsSchema = z.object({
  guestAlias: z.string().min(1).max(48),
  relativePath: z.string().max(4096).optional(),
});

export const ProjectStatParamsSchema = z.object({
  guestAlias: z.string().min(1).max(48),
  relativePath: z.string().max(4096).optional(),
});

export const ProjectReadFileParamsSchema = z.object({
  guestAlias: z.string().min(1).max(48),
  relativePath: z.string().min(1).max(4096),
});

export const MAX_WRITE_FILE_BASE64_CHARS = 16 * 1024 * 1024;

export const ProjectWriteFileParamsSchema = z.object({
  guestAlias: z.string().min(1).max(48),
  relativePath: z.string().min(1).max(4096),
  contentBase64: z.string().max(MAX_WRITE_FILE_BASE64_CHARS),
});

export const ProjectExecParamsSchema = z.object({
  guestAlias: z.string().min(1).max(48),
  command: z.string().min(1).max(512),
  args: z.array(z.string().max(4096)).max(128).default([]),
  options: z
    .object({
      relativeCwd: z.string().max(4096).optional(),
      tz: z.string().max(64).optional(),
      posixLocale: z.string().max(32).optional(),
      timeoutMs: z.number().int().min(50).max(300_000).optional(),
    })
    .optional(),
});
