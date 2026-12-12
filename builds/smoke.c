/* Parse one well-formed XML document through a supplied Android library. */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include "expat.h"

struct events {
    char names[24];
    size_t used;
    unsigned closed;
};

static void XMLCALL on_start(void *data, const XML_Char *name, const XML_Char **attrs) {
    struct events *seen = data;
    (void)attrs;
    const size_t size = strlen(name);
    if (size + seen->used + 1 < sizeof(seen->names)) {
        memcpy(seen->names + seen->used, name, size);
        seen->used += size;
        seen->names[seen->used++] = '/';
    }
}

static void XMLCALL on_end(void *data, const XML_Char *name) {
    (void)name;
    ((struct events *)data)->closed++;
}

#define LOAD(fn) __typeof__(fn) *p_##fn = (__typeof__(fn) *)dlsym(library, #fn)

int main(int count, char **args) {
    if (count != 2) return 1;
    void *library = dlopen(args[1], RTLD_NOW | RTLD_LOCAL);
    if (!library) {
        fprintf(stderr, "%s\n", dlerror());
        return 2;
    }
    LOAD(XML_ParserCreate);
    LOAD(XML_SetElementHandler);
    LOAD(XML_SetUserData);
    LOAD(XML_Parse);
    LOAD(XML_ExpatVersion);
    LOAD(XML_ParserFree);
    if (!p_XML_ParserCreate || !p_XML_SetElementHandler || !p_XML_SetUserData ||
        !p_XML_Parse || !p_XML_ExpatVersion || !p_XML_ParserFree) return 3;
    XML_Parser parser = p_XML_ParserCreate(NULL);
    if (!parser) return 4;
    struct events seen = {0};
    const char input[] = "<root><child/></root>";
    p_XML_SetUserData(parser, &seen);
    p_XML_SetElementHandler(parser, on_start, on_end);
    enum XML_Status status = p_XML_Parse(parser, input, (int)sizeof(input) - 1, XML_TRUE);
    p_XML_ParserFree(parser);
    if (status != XML_STATUS_OK || strcmp(seen.names, "root/child/") || seen.closed != 2) return 5;
    printf("%s\t%s\t%u\n", p_XML_ExpatVersion(), seen.names, seen.closed);
    return dlclose(library) != 0;
}
