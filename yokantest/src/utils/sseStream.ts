export interface SSEJsonParseResult<T = any> {
  events: T[];
  remainder: string;
  errors: Error[];
}

const normalizeSSEText = (text: string) => text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');

export function parseSSEJsonEvents<T = any>(previousRemainder: string, chunk: string): SSEJsonParseResult<T> {
  const combined = normalizeSSEText(`${previousRemainder || ''}${chunk || ''}`);
  const frames = combined.split('\n\n');
  const remainder = frames.pop() || '';
  const events: T[] = [];
  const errors: Error[] = [];

  for (const frame of frames) {
    const dataLines = frame
      .split('\n')
      .filter((line) => line.startsWith('data:'))
      .map((line) => line.slice(5).trimStart());

    if (dataLines.length === 0) {
      continue;
    }

    const payload = dataLines.join('\n').trim();
    if (!payload || payload === '[DONE]') {
      continue;
    }

    try {
      events.push(JSON.parse(payload) as T);
    } catch (error: any) {
      errors.push(new Error(`无法解析SSE数据: ${error?.message || String(error)}`));
    }
  }

  return { events, remainder, errors };
}

export async function consumeSSEJsonStream<T = any>(
  response: Response,
  onEvent: (event: T) => void,
  options: {
    signal?: AbortSignal;
    onMalformedEvent?: (error: Error) => void;
  } = {},
): Promise<void> {
  if (!response.body) {
    throw new Error('浏览器不支持读取流式响应');
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let remainder = '';

  const handleText = (text: string) => {
    const parsed = parseSSEJsonEvents<T>(remainder, text);
    remainder = parsed.remainder;
    parsed.events.forEach(onEvent);
    parsed.errors.forEach((error) => options.onMalformedEvent?.(error));
  };

  while (true) {
    if (options.signal?.aborted) {
      throw new DOMException('Stream aborted', 'AbortError');
    }

    const { value, done } = await reader.read();
    if (done) {
      const tail = decoder.decode();
      if (tail) {
        handleText(tail);
      }
      if (remainder.trim()) {
        handleText('\n\n');
      }
      break;
    }

    handleText(decoder.decode(value, { stream: true }));
  }
}
