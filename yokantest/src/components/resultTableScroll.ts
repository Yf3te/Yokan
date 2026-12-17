import type { TableProps } from 'antd';

type Columns<RecordType> = NonNullable<TableProps<RecordType>['columns']>;
type ScrollConfig<RecordType> = TableProps<RecordType>['scroll'];

export function resolveResultTableScroll<RecordType>(
  _columns: Columns<RecordType> | undefined,
  scroll: ScrollConfig<RecordType>
): ScrollConfig<RecordType> {
  if (!scroll) {
    return scroll;
  }

  const { x: _horizontalScroll, ...verticalOnlyScroll } = scroll;
  const hasVerticalScroll = Object.prototype.hasOwnProperty.call(verticalOnlyScroll, 'y');
  const hasScrollToFirstRow = Object.prototype.hasOwnProperty.call(
    verticalOnlyScroll,
    'scrollToFirstRowOnChange'
  );

  if (!hasVerticalScroll && !hasScrollToFirstRow) {
    return undefined;
  }

  return verticalOnlyScroll as ScrollConfig<RecordType>;
}
