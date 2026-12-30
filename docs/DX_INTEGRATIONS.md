# ADOMO Developer Integration Research

## n8n
Use the HTTP Request node with a confirmed ADOMO API endpoint.
A dedicated n8n integration remains unverified.

## LangChain
Record model results using the ADOMO Python tracking interface.
Verify message and usage mappings before implementing an adapter.

## OpenAI SDK
The repository README describes an instrumentation wrapper.
Compatibility still needs testing against the intended SDK version.

## OpenTelemetry
Explore mapping ADOMO traces to OpenTelemetry spans.
Native export support remains unverified.

## Recommendation
Prioritize the working Python quickstart before optional integrations.

## References
- https://docs.n8n.io/integrations/builtin/core-nodes/n8n-nodes-base.httprequest/
- https://docs.langchain.com/oss/python/langchain/messages
- https://github.com/openai/openai-python
- https://opentelemetry.io/docs/languages/python/instrumentation/
