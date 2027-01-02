// The Anthropic Messages API over fetch, with structured (JSON schema) output.
// Same pattern as the RYSH Kids blog writer: refusal and cut-off outputs are errors, never published.

export const STR = { type: 'string' };
export const obj = (props) => ({ type: 'object', properties: props, required: Object.keys(props), additionalProperties: false });

export function makeAsk({ fetch, apiKey, model, system, maxTokens = 16000, timeoutMs = 300000, baseUrl = 'https://api.anthropic.com' }) {
  if (!apiKey) throw new Error('ANTHROPIC_API_KEY is not set');
  const usage = { input: 0, output: 0, calls: 0 };
  let useFallbacks = true;
  async function ask(prompt, schema, { effort = 'medium' } = {}) {
    const body = {
      model,
      max_tokens: maxTokens,
      output_config: { effort, format: { type: 'json_schema', schema } },
      system,
      messages: [{ role: 'user', content: prompt }],
      ...(useFallbacks ? { fallbacks: 'default' } : {}),
    };
    const headers = { 'content-type': 'application/json', 'x-api-key': apiKey, 'anthropic-version': '2023-06-01', ...(useFallbacks ? { 'anthropic-beta': 'server-side-fallback-2026-07-01' } : {}) };
    const r = await fetch(`${baseUrl}/v1/messages${useFallbacks ? '?beta=true' : ''}`, { method: 'POST', headers, body: JSON.stringify(body), signal: AbortSignal.timeout(timeoutMs) });
    const text = await r.text();
    if (!r.ok) {
      // Older accounts may not have the fallback beta: retry once without it.
      if (useFallbacks && r.status === 400 && /fallback|beta/i.test(text)) {
        useFallbacks = false;
        return ask(prompt, schema, { effort });
      }
      throw new Error(`Anthropic API ${r.status}: ${text.slice(0, 300)}`);
    }
    const res = JSON.parse(text);
    usage.input += res.usage?.input_tokens || 0;
    usage.output += res.usage?.output_tokens || 0;
    usage.calls++;
    if (res.stop_reason === 'refusal') throw new Error(`model declined (${res.stop_details?.category || 'no category'})`);
    if (res.stop_reason === 'max_tokens') throw new Error('model output was cut off');
    const out = (res.content || []).filter((b) => b.type === 'text').map((b) => b.text).join('');
    return JSON.parse(out);
  }
  return { ask, usage };
}
