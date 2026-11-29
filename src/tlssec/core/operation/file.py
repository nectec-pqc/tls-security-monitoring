from pathlib import Path
from typing import (
    Annotated,
    Union,
)

import bs4
from pydantic import (
    Field,
    JsonValue,
    TypeAdapter,
)
import yaml

import tlssec.core.model as m
from tlssec.core.nmap import NmapRaw
from tlssec.core.ssh_audit import SshAuditRaw
from tlssec.core.testssl import TestsslPrettyRaw
from tlssec.task import as_task, FirstSuccessTaskGroup


@as_task()
def ReadText(source: Path | str) -> str:
    match source:
        case Path():
            return source.read_text()
        case str():
            return source
        case _:
            raise TypeError('source of text must either be a file path to read from, or string content to be used directly')


@as_task(dependency = ReadText)
def ReadYaml(content: str) -> JsonValue:
    try:
        return yaml.safe_load(content)
    except yaml.YAMLError as e:
        raise ValueError('Content is not a valid YAML') from e


@as_task(dependency = ReadText)
def ReadXml(content: str) -> m.XmlRaw:
    return m.XmlRaw(
        type = 'xml',
        content = content,
    )


@as_task(dependency = ReadYaml)
def ReadTlssecNativeDocument(doc) -> m.Document:
    ConcreteExternalRaw = Annotated[
        Union[
            NmapRaw,
            SshAuditRaw,
            TestsslPrettyRaw,
        ],
        Field(discriminator = 'type'),
    ]
    SingleNativeDocument = Annotated[
        Union[
            m.TagsDocument,
            m.EndpointDocument,
            m.ExternalDocument[ConcreteExternalRaw],
        ],
        Field(discriminator = 'kind'),
    ]
    NativeDocument = Annotated[
        Union[
            m.DocumentList[SingleNativeDocument],
            SingleNativeDocument,
        ],
        Field(discriminator = 'kind'),
    ]
    return TypeAdapter(NativeDocument).validate_python(doc)


@as_task(dependency = ReadXml)
def ReadNmapXml(doc: m.XmlRaw) -> m.ExternalDocument[NmapRaw]:
    return m.ExternalDocument[NmapRaw](
        data = {
            'content': doc.content,
            'soup': doc.soup,
        },
    )


@as_task(dependency = ReadYaml)
def ReadTestsslJsonPretty(doc) -> m.ExternalDocument[TestsslPrettyRaw]:
    return m.ExternalDocument[TestsslPrettyRaw](
        data = {'content': doc},
    )


@as_task(dependency = ReadYaml)
def ReadSshAudit(doc) -> m.ExternalDocument[SshAuditRaw]:
    return m.ExternalDocument[SshAuditRaw](
        data = {'content': doc},
    )


class FiletypeRegistry:
    """Keep tabs of what file loaders are enabled"""
    def __init__(self):
        # NOTE: Later, we might want to register FiletypeSpec object
        # containing name, loader, source (extension enabling the filetype)
        # instead of just the loader tasks.
        # TODO: discover tlssec extensions and register filetypes they enabled
        self._loader = FirstSuccessTaskGroup(
            [
                ReadTlssecNativeDocument,
                ReadTestsslJsonPretty,
                ReadSshAudit,
                ReadNmapXml,
            ],
            skippable = ValueError,
        )

    def load(self, path: Path | str) -> m.Document:
        return self._loader.run(path)
