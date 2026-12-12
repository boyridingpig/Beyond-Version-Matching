/* The generated header contains only the selected upstream test and its helpers. */
#include "selected_regression.h"
#include <dlfcn.h>
#include <limits.h>

int main(int argc, char **argv) {
  if (argc != 2) return 2;
  /* Confirm that the symbol actually resolved to the requested target artifact. */
  Dl_info info;
  char actual[PATH_MAX], requested[PATH_MAX];
  if (!dladdr((const void *)XML_ParserCreate, &info)
      || !realpath(info.dli_fname, actual) || !realpath(argv[1], requested)
      || strcmp(actual, requested) != 0) return 3;

  TCase *test = tcase_create("streaming UTF-8");
  Suite *suite = suite_create("selected upstream regression");
  suite_add_tcase(suite, test);
  tcase_add_checked_fixture(test, basic_setup, basic_teardown);
  tcase_add_test(test, test_utf8_in_cdata_section);
  SRunner *runner = srunner_create(suite);
  srunner_run_all(runner, CK_SILENT);
  const int checks = runner->nchecks, failed = srunner_ntests_failed(runner);
  printf("%s\t%d\t%d\n", XML_ExpatVersion(), checks, failed);
  srunner_free(runner);
  return !(checks == 1 && failed == 0);
}
