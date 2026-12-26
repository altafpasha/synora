export interface AiCommandResultEnvelope {
  type: "ai_command_completed" | "ai_command_failed";
  commandId: string;
  result?: Record<string, unknown>;
  errorCode?: string;
  errorMessage?: string;
}

export function sendAiCommandAck(
  sendWs: (payload: Record<string, unknown>) => boolean,
  commandId: string,
): boolean {
  return sendWs({ type: "ai_command_ack", commandId });
}

export function sendAiCommandStarted(
  sendWs: (payload: Record<string, unknown>) => boolean,
  commandId: string,
): boolean {
  return sendWs({ type: "ai_command_started", commandId });
}

export function sendAiCommandSuccess(
  sendWs: (payload: Record<string, unknown>) => boolean,
  commandId: string,
  result: Record<string, unknown>,
): boolean {
  return sendWs({
    type: "ai_command_completed",
    commandId,
    result,
  });
}

export function sendAiCommandFailure(
  sendWs: (payload: Record<string, unknown>) => boolean,
  commandId: string,
  errorCode: string,
  errorMessage: string,
): boolean {
  return sendWs({
    type: "ai_command_failed",
    commandId,
    errorCode,
    errorMessage,
  });
}
