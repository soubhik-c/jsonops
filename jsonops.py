#!/usr/bin/env python3
import argparse
import enum
import json
import os
import pprint
import sys
import unittest
from argparse import Namespace
from functools import reduce, partial

import jsondiff as jd
import jsonpath as pyjsonpath

def add_common_options(parser, **kwargs):
  log_opts = parser.add_mutually_exclusive_group()
  # .add_argument("-v", "--verbosity", type=int, choices=[0, 1, 2])
  log_opts.add_argument("-v", "--verbose", action="count", default=0, help="repeat like -vv to increase verbosity")
  log_opts.add_argument("-q", "--quiet", action="store_true", default=False)
  parser.add_argument("-d", "--debug", action="store_true", default=False)
  parser.add_argument('-cj', "--compact", action="store_true", help="compact format the json", default=False)
  return kwargs


def diff_options(parser, **kwargs):
  parser.add_argument('file1', help="base file")
  parser.add_argument('file2', help="modified file")
  parser.add_argument('-j', '--json', action='store_true', help="show diff json compatible", default=False)
  return kwargs


def query_options(parser, **kwargs):
  parser.add_argument('file', help="policy json file. - reads from stdin")
  parser.add_argument('json_path',
                      help="json path either RFC 9535 format or jq command input, if with -jq, '' defaults to users & accesses")
  parser.add_argument("select", nargs='*',
                      help="zero or more RFC 9535 relative path fields to select on matched json_path output, ignored for -jq, zero args defaults to users & accesses")
  query_tool = parser.add_mutually_exclusive_group()
  query_tool.add_argument("-jq", "--use-jq", action="store_true", default=False, help="use command line jq")
  query_tool.add_argument("-pj", "--use-pyjson", action="store_true", default=True,
                          help="use python-jsonpath RFC 9535/6901 syntax (default). more details https://jg-rp.github.io/python-jsonpath/query/")
  return kwargs


def add_patch_json_path_options(parser, **kwargs):
  parser.add_argument('base_file', help="base json file which needs to be edited. - reads from stdin")
  parser.add_argument('patch_file', help="append patch action(s) to a target patch file. - writes to stdout")
  parser.add_argument('json_path',
                      help="json path. arrays can be suffixed with '/index-or-slice'. Can be RFC9535(findall) or RFC6901(jsonpointer) syntax")
  parser.add_argument('-a', '--index-or-slice', nargs='?', default=None, const='',
                      help="array slice")
  return kwargs


def patch_add_options(parser, **kwargs):
  add_patch_json_path_options(parser, **kwargs)
  parser.add_argument('json_value', help="value")
  parser.add_argument('-k', '--dict-key', nargs='?', default=None,
                      help="dictionary key")
  parser.add_argument('-f', '--force', action="store_true", default=False, help="value")
  return kwargs


def patch_remove_options(parser, **kwargs):
  add_patch_json_path_options(parser, **kwargs)
  return kwargs


def patch_replace_options(parser, **kwargs):
  add_patch_json_path_options(parser, **kwargs)
  parser.add_argument('json_value', help="value")
  return kwargs


def patch_copy_options(parser, **kwargs):
  add_patch_json_path_options(parser, **kwargs)
  return kwargs


def patch_apply_options(parser, **kwargs):
  parser.add_argument('patch_file', help="JSONPatch file")
  parser.add_argument('source_file', help="source policy json file on which to apply patch. - reads from stdin")
  parser.add_argument('output_file', help="final output policy json file. - writes to stdout")
  return kwargs


def add_default_json_filname(op, **kwargs):
  last_cmd = op.prog.split(' ')[-1]
  kwargs['default_json_filename'] = f"{last_cmd}.json"
  return kwargs


def write_json(output, outfile, args):
  if args.compact:
    try:
      from customjsonformatter import CompactJsonFormatter
      json.dump(output, outfile, cls=CompactJsonFormatter, ensure_ascii=False)
      return
    except ImportError:
      pass
  json.dump(output, outfile, indent=1, ensure_ascii=False)


def log_json_output(data, args):
  keys = ("name", "type")
  if type(data) is dict:
    log(0, f"{pprint.pformat([{k: data[k]} for k in data.keys() if k in keys], compact=False, sort_dicts=True)}",
        args)
  elif type(data) is list:
    def serviceInfo(m, i):
      k, v = i
      if k in keys:
        m[k] = v
      return m

    log(0, f"{pprint.pformat([reduce(serviceInfo, x.items(), {}) for x in data], compact=False, sort_dicts=True)}",
        args)
  else:
    log(0, f"{pprint.pformat(data, compact=False)}",
        args)


def log(level, message, args, log_action=lambda m: print(m)):
  if (not args.quiet) and args.verbose >= level:
    log_action(message)


__missing_arg = lambda: object()


def get_optional_arg(args, attribute, default=__missing_arg, missing_attr=__missing_arg):
  if hasattr(args, attribute):
    val = getattr(args, attribute)
    if val is None:
      return None if default is __missing_arg else default()
    else:
      return val
  else:
    return None if missing_attr is __missing_arg else missing_attr()


def conditional_open(stream, f, mode):
  return stream if f == '-' else open(f, mode, encoding='UTF-8')


def diff_json(args):
  validate_mutually_exclusive('-', args, 'file1', 'file2')
  with conditional_open(sys.stdin, args.file1, 'r') as f1, \
    conditional_open(sys.stdin, args.file2, 'r') as f2:
    o = jd.diff(json.load(f1), json.load(f2))

    if not args.json:
      for k, e in o.items():
        print(f"{k} -> {e}")
      return

    def stringify_dict(d, *newd):
      if isinstance(d, dict):
        m = {}
        for k, v in d.items():
          if isinstance(k, jd.symbols.Symbol):
            m[k.__str__()] = stringify_dict(v, *newd)
          else:
            m[k] = stringify_dict(v, *newd)
        return m
      elif isinstance(d, list):
        return [stringify_dict(v, *newd) for v in d]
      elif isinstance(d, tuple):
        return list(stringify_dict(v, *newd) for v in d)
      else:
        return d

    newo = stringify_dict(o, *[])
    write_json(newo, sys.stdout, args)


def query_json(args):
  if len(args.json_path) == 0 and args.use_jq:
    setattr(args, 'json_path',
            '.[]|{"id":.id, "name":.name, "users":.policyItems[0].users, "accesses":[.policyItems[0].accesses[].type]}')
  elif len(args.json_path) == 0 and args.use_pyjson:
    setattr(args, 'json_path', '.*')

  with sys.stdin if args.file == '-' else open(args.file, 'r', encoding='UTF-8') as f:
    if args.use_jq:
      jq_query(args, f)
      return

    log(1, f"querying {args.json_path}", args)
    q = pyjsonpath.query(args.json_path, json.load(f))
    output = []
    select_cols = ['id', 'name', 'policyItems[0].users', 'policyItems[0].accesses[*].type'] if len(args.select) == 0 \
      else args.select

    # print(list(q.values()))
    for o in q.select(*select_cols):
      output.append(o)
    write_json(output, sys.stdout, args)


def get_json_value(args):
  v = args.json_value
  try:
    v = json.loads(args.json_value)
    log(1, f"json value: {v}", args)
    return v
  except json.decoder.JSONDecodeError as ignore:
    log(1, f"return {v} as string bc json.loads error: {ignore}", args)
    return v


def patch_add(args):
  with conditional_open(sys.stdin, args.base_file, 'r') as input, \
    conditional_open(sys.stdout, args.patch_file, 'a+') as patch_file:
    data = json.load(input)

    def add_end_of_array(matched, suffix, json_path):
      if isinstance(matched, list) and suffix is None:
        log(2, f"adding - suffix to {json_path}", args)
        return '/'.join([json_path, '-'])
      elif isinstance(matched, dict) and args.dict_key is not None:
        return '/'.join([json_path, args.dict_key])
      return json_path

    new_actions = list(map(lambda p: {"op": "add", "path": p, "value": get_json_value(args), },
                           finditer(data, args, True, add_end_of_array)))
    if len(new_actions) == 0:
      log(0, f"No new actions found", args)
      return
    save_to_patch_file(patch_file, new_actions, 'add', args)


def patch_remove(args):
  with conditional_open(sys.stdin, args.base_file, 'r') as input, \
    conditional_open(sys.stdout, args.patch_file, 'a+') as patch_file:
    data = json.load(input)
    new_actions = list(map(lambda p: {"op": "remove", "path": p},
                           finditer(data, args)))
    save_to_patch_file(patch_file, new_actions, 'remove', args)


def patch_replace(args):
  with conditional_open(sys.stdin, args.base_file, 'r') as input, \
    conditional_open(sys.stdout, args.patch_file, 'a+') as patch_file:
    data = json.load(input)

    new_actions = list(map(lambda p: {"op": "replace", "path": p, "value": get_json_value(args)},
                           finditer(data, args)))
    save_to_patch_file(patch_file, new_actions, 'replace', args)


def patch_copy(args):
  pass


def patch_move(args):
  pass


def finditer(data, args, allow_dash=False, process_matched=lambda m, suffix, jp: jp):
  allow_parent = False
  json_path = str(args.json_path)
  idx_or_slice, add_dash_suffix = get_array_index_or_slices(args, allow_dash)
  if json_path.startswith('/'):
    jp = "/".join([json_path, idx_or_slice]) if idx_or_slice is not None else json_path
    # this is RFC 6901 JSONPointer absolute path
    matched = resolve_json_path(json_path if add_dash_suffix else jp, data, allow_parent, args)
    yield process_matched(matched, idx_or_slice, jp)
  else:
    # so it's RFC 9535 syntax https://jg-rp.github.io/python-jsonpath/syntax/
    for m in pyjsonpath.finditer(json_path, data):
      jp = str(m.pointer().join(idx_or_slice) if idx_or_slice is not None else m.pointer())
      matched = resolve_json_path(str(m.pointer()) if add_dash_suffix else jp, data, allow_parent, args)
      yield process_matched(matched, idx_or_slice, jp)


def resolve_json_path(jp, data, allow_parent, args):
  log(2, f"resolving json path: {jp}", args)
  try:
    matched = pyjsonpath.pointer.resolve(jp, data)
    if allow_parent and matched is None:
      parent = str(pyjsonpath.pointer.JSONPointer(jp).parent())
      matched = pyjsonpath.pointer.resolve(parent, data)
    return matched
  except Exception as e:
    raise ValueError(f"{jp} -> {e}") from e


def get_array_index_or_slices(args, allow_dash):
  sl = str(args.index_or_slice).strip() if args.index_or_slice is not None else ''
  is_dash = sl == '-'
  if allow_dash and is_dash:
    return sl, True  # patch "add" allows /- suffix but "remove" doesn't
  if len(sl) > 0:
    int(sl)  # verify it's an int, else patch will fail
    return sl, False
  return None, False


def save_to_patch_file(patch_file, new_actions, op, args):
  log(3, f"new actions determined before deduplication", args, partial(log_output, new_actions, args))

  patch_data, deduped_new_actions = dedup_patch_actions(patch_file, new_actions)
  if len(deduped_new_actions) == 0:
    raise SystemExit(f"Nothing to {op} using {args.json_path}")
  log(2, f"new action(s) that will be appended to {args.patch_file}", args,
      partial(log_output, deduped_new_actions, args))

  patch_data.extend(deduped_new_actions)
  overwrite_json_file(patch_file, patch_data, args)
  log(1 if patch_file == sys.stdout else 0, f"patched {len(deduped_new_actions)} {args.json_path} in {args.patch_file}",
      args)


def patch_apply(args):
  validate_mutually_exclusive('-', args, 'patch_file', 'source_file')
  with conditional_open(sys.stdin, args.patch_file, 'r') as patch_file, \
    conditional_open(sys.stdin, args.source_file, 'r') as source_file, \
    conditional_open(sys.stdout, args.output_file, 'w') as output_file:
    src = json.load(source_file)
    try:
      applied = pyjsonpath.patch.apply(json.load(patch_file), src)
      write_json(applied, output_file, args)
    except Exception as e:
      write_json(src, sys.stderr, args)  # patch.apply returns partially applied in-place data
      raise ValueError(f"{patch_file.name} -> {source_file.name}: {e}") from e


def validate_mutually_exclusive(tok, args, *src):
  found = []
  for a in src:
    if getattr(args, a) == tok:
      found.append(a)
  if len(found) > 1:
    raise SystemExit(f"only one can read from stdin out of {found}")


def dedup_patch_actions(patch_file, new_actions):
  if file_size(patch_file) <= 0:
    return [], new_actions

  data = json.load(patch_file)
  existing_entries = list(map(lambda p: "\t".join(str(p.values())), data))
  return data, list(filter(lambda e: "\t".join(str(e.values())) not in existing_entries, new_actions))


def file_size(file):
  if file == sys.stdout:
    return -1
  try:
    file.seek(0, os.SEEK_END)
    return file.tell()
  finally:
    file.seek(0)


def log_output(o, args, m):
  print(m)
  withcompact = Namespace(**vars(args))
  withcompact.compact = True
  write_json(o, sys.stdout, withcompact)
  print()


def overwrite_json_file(file, data, args):
  if file != sys.stdout:
    file.seek(0)
    file.truncate()
    file.seek(0)
  write_json(data, file, args)
  print() if file == sys.stdout else None


def jq_query(args, f):
  try:
    import jq
  except ImportError:
    raise SystemExit(f"could not import jq")
  output = jq.compile(args.json_path).input(json.load(f)).all()
  write_json(output, sys.stdout, args)


class TestJsonOps(unittest.TestCase):
  def setUp(self):
    self.base_data = [{
      "id": 110,
      "guid": "64ae218c-c858-424b-9c6f-3e286fccb205",
      "isEnabled": True,
      "createdBy": "Admin",
      "updatedBy": "Admin",
      "createTime": 1747757295888,
      "updateTime": 1755085648227,
      "version": 17,
      "service": "cm_trino",
      "name": "all - trinouser",
      "policyType": 0,
      "policyPriority": 0,
      "description": "Policy for all - trinouser",
      "resourceSignature": "818d4772d1cdcd9667d707a63cb086601584a7bdd45f03666a3e42e5bb7b4e91",
      "isAuditEnabled": True,
      "resources": {
        "trinouser": {
          "values": ["*"],
          "isExcludes": False,
          "isRecursive": False
        }
      },
      "policyItems": [
        {
          "accesses": [
            {"type": "impersonate", "isAllowed": True}
          ],
          "users": ["trino", "admin", "dwxdevuser"],
          "delegateAdmin": True
        }
      ],
      "serviceType": "trino",
      "isDenyAllElse": False
    }]

  def test_add_patch_single_value(self):
    cmd = "patch add - - '.[*].policyItems[0].users' superuser "


class OpType(enum.Enum):
  # HTTP = 1
  JSON = 2

  def add_command_arguments(self, parser, actions, options, **kwargs):
    match self:
      # case OpType.HTTP:
      #   for a, op in actions.items():
      #     sub_parser = parser.add_parser(a)
      #     extra_args = options(sub_parser, **kwargs.copy()) if options is not None else kwargs
      #     self.add_sub_commands(sub_parser, op, add_http_command_options, **extra_args)
      case OpType.JSON:
        for a, op in actions.items():
          sub_parser = parser.add_parser(a)
          extra_args = options(sub_parser, **kwargs.copy()) if options is not None else kwargs
          self.add_sub_commands(sub_parser, op, options, **extra_args)

  def add_sub_commands(self, sub_parser, operation, add_command_opts, **kwargs):
    if isinstance(operation, dict):
      sub_sub_parsers = sub_parser.add_subparsers(help=f'further {len(operation)} cmds', dest='action')
      self.add_command_arguments(sub_sub_parsers, operation, add_command_opts, **kwargs)
    elif isinstance(operation, tuple):
      opts, act = operation
      self.add_sub_commands(sub_parser, act, opts, **kwargs)
    else:
      add_command_opts(sub_parser, **kwargs)
      sub_parser.set_defaults(action=operation)


ACTIONS = {
  OpType.JSON: (add_common_options, {
    'diff': (diff_options, diff_json),
    'query': (query_options, query_json),
    'patch': {
      'add': (patch_add_options, patch_add),
      'remove': (patch_remove_options, patch_remove),
      'replace': (patch_replace_options, patch_replace),
      'copy': (patch_copy_options, patch_copy),
      'apply': (patch_apply_options, patch_apply), },
  }),
}

epilog = f"""\n\nExample:
         # add superuser to all policies
         cat policy.json | %(prog)s json patch add - tmp.patch '.[*].policyItems[0].users' superuser

         # remove last added user from all policies           
         %(prog)s json patch remove policy.json tmp.patch '.[*].policyItems[0].users' -a -1  
         
         # apply the generated tmp.patch to policy.json & see the diff 
         %(prog)s json patch apply tmp.patch policy.json - | %(prog)s json diff policy.json - 
                    
         note: 
          - <url> can be of form http://<fqdn>:7183/cmf/home or http://<fqdn>:6182
          - for more help use -h with each subcommand 
"""


def main():
  cmd_parser = argparse.ArgumentParser(prog="jsonops", epilog=epilog,
                                       formatter_class=argparse.RawDescriptionHelpFormatter)
  sub_parsers = cmd_parser.add_subparsers(help='further operations', dest='root_action')

  for a, op in ACTIONS.items():
    common, subcmds = op
    a.add_command_arguments(sub_parsers, subcmds, common, **{})

  match len(sys.argv):
    case 1:
      cmd_parser.print_help(sys.stderr)
      print()
      sys.exit(1)
    case 2:
      cmd_parser.parse_args([sys.argv[1], "-h"])
    case 3:
      if sys.argv[1] == 'json':
        cmd_parser.parse_args([*sys.argv[1:], "-h"])

  opts = cmd_parser.parse_args()
  log(2, f"Parsed arguments {opts}", opts)
  try:
    opts.action(opts)
  except Exception as e:
    if opts.debug:
      raise
    raise SystemExit(e) from None

# https://devsjc.github.io/blog/20240627-the-complete-guide-to-pyproject-toml/#ditching-requirements-txt
if __name__ == '__main__':
  main()
