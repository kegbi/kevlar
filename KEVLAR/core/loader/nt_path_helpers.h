#pragma once

#include <string>
#include "include/ntoskrnl_struct.h"

OBJECT_ATTRIBUTES TranslateObjAttr(OBJECT_ATTRIBUTES* UcOa, OBJECT_ATTRIBUTES& LocalOa, UNICODE_STRING& LocalName);
void RewriteSystemRootPath(OBJECT_ATTRIBUTES& Oa, UNICODE_STRING& Name, std::wstring& Storage);
bool RewriteDumpMiniportAlias(OBJECT_ATTRIBUTES& Oa, UNICODE_STRING& Name, std::wstring& Storage);
