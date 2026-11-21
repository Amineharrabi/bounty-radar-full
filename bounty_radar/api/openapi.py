"""OpenAPI helpers: bodies are parsed manually (JSON or XML), so document them explicitly."""
from __future__ import annotations

from pydantic import BaseModel


def _inline(schema: dict) -> dict:
    defs = schema.pop("$defs", {})

    def walk(node):
        if isinstance(node, dict):
            ref = node.get("$ref")
            if ref and ref.startswith("#/$defs/"):
                return walk(dict(defs[ref.split("/")[-1]]))
            return {k: walk(v) for k, v in node.items()}
        if isinstance(node, list):
            return [walk(v) for v in node]
        return node

    return walk(schema)


def body_doc(model: type[BaseModel], xml: bool = True, xml_example: str | None = None) -> dict:
    schema = _inline(model.model_json_schema())
    content = {"application/json": {"schema": schema}}
    if xml:
        content["application/xml"] = {
            "schema": {"type": "string", "description": "XML document valid against watchlist.xsd"},
            **({"example": xml_example} if xml_example else {}),
        }
    return {"requestBody": {"required": True, "content": content}}


def xml_body_doc(description: str, example: str | None = None) -> dict:
    c = {"schema": {"type": "string", "description": description}}
    if example:
        c["example"] = example
    return {"requestBody": {"required": True, "content": {"application/xml": c}}}
