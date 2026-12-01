#ifndef REPORT_H
#define REPORT_H

#include "analyzer.h"

void print_report(Analyzer *analyzer);
int  export_csv(Analyzer *analyzer, const char *path);

#endif
