# ADOMO Developer Integration Research

## Existing SDK capabilities

The Python SDK provides local request tracking and SQLite storage. The DX example exercises these capabilities with synthetic data. The repository README also describes an OpenAI-compatible instrumentation wrapper. Its interoperability with a specific OpenAI SDK version has not been verified in this workstream.

## Proposed integration approaches

| Tool | Proposed approach |
| --- | --- |
| n8n | Evaluate the HTTP Request node against a confirmed ADOMO API endpoint and request schema. |
| LangChain | Map model results and available usage fields to the Python tracking interface. |
| OpenAI SDK | Evaluate the documented wrapper against the intended SDK version and required response formats. |
| OpenTelemetry | Investigate mapping trace data to OpenTelemetry spans and whether an exporter is available. |

## Verification status

The local Python tracking example passed its targeted test. The approaches above are research proposals. End-to-end interoperability, native n8n and LangChain adapters, OpenAI SDK version compatibility, and OpenTelemetry export remain unverified. No production support is claimed for these integrations.

## References

- https://docs.n8n.io/integrations/builtin/core-nodes/n8n-nodes-base.httprequest/
- https://docs.langchain.com/oss/python/langchain/messages
- https://github.com/openai/openai-python
- https://opentelemetry.io/docs/languages/python/instrumentation/
