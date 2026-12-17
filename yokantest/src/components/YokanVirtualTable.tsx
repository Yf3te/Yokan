'use client';

import React, {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { Drawer, Table } from 'antd';
import type { TableProps } from 'antd';

import { resolveResultTableScroll } from './resultTableScroll';

type GenericRecord = Record<string, any>;

type DetailTitle<RecordType> =
  | React.ReactNode
  | ((record: RecordType) => React.ReactNode);

export interface YokanVirtualTableProps<RecordType extends GenericRecord = GenericRecord>
  extends TableProps<RecordType> {
  bodyHeight?: number;
  containerClassName?: string;
  containerStyle?: React.CSSProperties;
  defaultBodyHeight?: number;
  detailTitle?: DetailTitle<RecordType>;
  enableVirtual?: boolean;
  hasMore?: boolean;
  loadingMore?: boolean;
  maxBodyHeight?: number;
  minBodyHeight?: number;
  onReachBottom?: () => void;
  renderDetail?: (record: RecordType) => React.ReactNode;
  resizeDebounceMs?: number;
  resizeTolerance?: number;
  rowHeight?: number;
  virtualThreshold?: number;
}

const DEFAULT_BODY_HEIGHT = 460;
const DEFAULT_MIN_BODY_HEIGHT = 260;
const DEFAULT_RESIZE_DEBOUNCE = 80;
const DEFAULT_RESIZE_TOLERANCE = 8;
const DEFAULT_ROW_HEIGHT = 40;
const DEFAULT_VIRTUAL_THRESHOLD = 80;
const DEFAULT_BOTTOM_OFFSET = 96;
const PAGINATION_HEIGHT_RESERVE = 72;

function joinClassNames(...values: Array<string | undefined | false>) {
  return values.filter(Boolean).join(' ');
}

function resolveDetailTitle<RecordType>(
  record: RecordType | null,
  title?: DetailTitle<RecordType>
) {
  if (!record) {
    return null;
  }
  if (typeof title === 'function') {
    return title(record);
  }
  return title ?? '详情';
}

function useStableTableBodyHeight(
  containerRef: React.RefObject<HTMLDivElement | null>,
  {
    bodyHeight,
    defaultBodyHeight,
    maxBodyHeight,
    minBodyHeight,
    paginationEnabled,
    resizeDebounceMs,
    resizeTolerance,
  }: {
    bodyHeight?: number;
    defaultBodyHeight: number;
    maxBodyHeight?: number;
    minBodyHeight: number;
    paginationEnabled: boolean;
    resizeDebounceMs: number;
    resizeTolerance: number;
  }
) {
  const [measuredHeight, setMeasuredHeight] = useState(
    Math.max(defaultBodyHeight, minBodyHeight)
  );
  const frameRef = useRef<number | null>(null);
  const timeoutRef = useRef<number | null>(null);
  const lastHeightRef = useRef(measuredHeight);

  const measure = useCallback(() => {
    if (typeof bodyHeight === 'number' && bodyHeight > 0) {
      const nextExplicitHeight = Math.max(bodyHeight, minBodyHeight);
      if (Math.abs(nextExplicitHeight - lastHeightRef.current) < resizeTolerance) {
        return;
      }
      lastHeightRef.current = nextExplicitHeight;
      setMeasuredHeight(nextExplicitHeight);
      return;
    }

    const container = containerRef.current;
    if (!container) {
      return;
    }

    let nextHeight =
      container.clientHeight - (paginationEnabled ? PAGINATION_HEIGHT_RESERVE : 0);

    if (!Number.isFinite(nextHeight) || nextHeight <= 0) {
      nextHeight = defaultBodyHeight;
    }

    nextHeight = Math.max(minBodyHeight, Math.floor(nextHeight));

    if (typeof maxBodyHeight === 'number' && maxBodyHeight > 0) {
      nextHeight = Math.min(nextHeight, maxBodyHeight);
    }

    if (Math.abs(nextHeight - lastHeightRef.current) < resizeTolerance) {
      return;
    }

    lastHeightRef.current = nextHeight;
    setMeasuredHeight(nextHeight);
  }, [
    bodyHeight,
    containerRef,
    defaultBodyHeight,
    maxBodyHeight,
    minBodyHeight,
    paginationEnabled,
    resizeTolerance,
  ]);

  useEffect(() => {
    measure();

    if (typeof bodyHeight === 'number' && bodyHeight > 0) {
      return;
    }

    const container = containerRef.current;
    if (!container || typeof ResizeObserver === 'undefined') {
      return;
    }

    const scheduleMeasure = () => {
      if (timeoutRef.current !== null) {
        window.clearTimeout(timeoutRef.current);
      }
      timeoutRef.current = window.setTimeout(() => {
        if (frameRef.current !== null) {
          window.cancelAnimationFrame(frameRef.current);
        }
        frameRef.current = window.requestAnimationFrame(measure);
      }, resizeDebounceMs);
    };

    const observer = new ResizeObserver(() => {
      scheduleMeasure();
    });

    observer.observe(container);
    if (container.parentElement) {
      observer.observe(container.parentElement);
    }

    window.addEventListener('resize', scheduleMeasure);

    return () => {
      observer.disconnect();
      window.removeEventListener('resize', scheduleMeasure);
      if (timeoutRef.current !== null) {
        window.clearTimeout(timeoutRef.current);
      }
      if (frameRef.current !== null) {
        window.cancelAnimationFrame(frameRef.current);
      }
    };
  }, [bodyHeight, containerRef, measure, resizeDebounceMs]);

  return measuredHeight;
}

export default function YokanVirtualTable<
  RecordType extends GenericRecord = GenericRecord,
>(props: YokanVirtualTableProps<RecordType>) {
  const {
    bodyHeight,
    className,
    columns,
    containerClassName,
    containerStyle,
    dataSource,
    defaultBodyHeight = DEFAULT_BODY_HEIGHT,
    detailTitle,
    enableVirtual = true,
    hasMore = false,
    loadingMore = false,
    maxBodyHeight,
    minBodyHeight = DEFAULT_MIN_BODY_HEIGHT,
    onReachBottom,
    onRow,
    onScroll,
    pagination,
    renderDetail,
    resizeDebounceMs = DEFAULT_RESIZE_DEBOUNCE,
    resizeTolerance = DEFAULT_RESIZE_TOLERANCE,
    rowClassName,
    rowHeight = DEFAULT_ROW_HEIGHT,
    scroll,
    style,
    virtualThreshold = DEFAULT_VIRTUAL_THRESHOLD,
    ...rest
  } = props;

  const records = useMemo(
    () => ((Array.isArray(dataSource) ? dataSource : []) as RecordType[]),
    [dataSource]
  );
  const paginationEnabled = pagination !== false;
  const containerRef = useRef<HTMLDivElement>(null);
  const [detailRecord, setDetailRecord] = useState<RecordType | null>(null);
  const bodyViewportHeight = useStableTableBodyHeight(containerRef, {
    bodyHeight,
    defaultBodyHeight,
    maxBodyHeight,
    minBodyHeight,
    paginationEnabled,
    resizeDebounceMs,
    resizeTolerance,
  });

  const mergedScroll = useMemo(() => {
    const nextScroll =
      resolveResultTableScroll(columns, { ...(scroll || {}) }) || {};
    if (bodyViewportHeight > 0) {
      nextScroll.y = bodyViewportHeight;
    }
    return nextScroll;
  }, [bodyViewportHeight, columns, scroll]);

  const shouldUseVirtual =
    enableVirtual &&
    records.length >= virtualThreshold &&
    bodyViewportHeight > 0 &&
    typeof mergedScroll.x === 'number' &&
    typeof mergedScroll.y === 'number';

  const mergedRowClassName = useCallback(
    (record: RecordType, index: number) => {
      const baseClassName =
        typeof rowClassName === 'function'
          ? rowClassName(record, index, 0)
          : rowClassName || '';

      return joinClassNames(
        baseClassName,
        shouldUseVirtual && 'yokan-virtual-table-row'
      );
    },
    [rowClassName, shouldUseVirtual]
  );

  const mergedOnRow = useCallback(
    (record: RecordType, index?: number) => {
      const baseHandlers = onRow?.(record, index) || {};

      if (!renderDetail) {
        return baseHandlers;
      }

      const baseDoubleClick = baseHandlers.onDoubleClick;

      return {
        ...baseHandlers,
        onDoubleClick: (event: React.MouseEvent<HTMLElement>) => {
          if (typeof baseDoubleClick === 'function') {
            baseDoubleClick(event);
          }
          setDetailRecord(record);
        },
        style: {
          ...(baseHandlers.style || {}),
          cursor: 'pointer',
        } as React.CSSProperties,
      };
    },
    [onRow, renderDetail]
  );

  const handleScroll = useCallback(
    (event: React.UIEvent<HTMLDivElement>) => {
      if (typeof onScroll === 'function') {
        onScroll(event);
      }

      if (!onReachBottom || !hasMore || loadingMore) {
        return;
      }

      const target = event.currentTarget;
      const remaining =
        target.scrollHeight - target.scrollTop - target.clientHeight;

      if (remaining <= DEFAULT_BOTTOM_OFFSET) {
        onReachBottom();
      }
    },
    [hasMore, loadingMore, onReachBottom, onScroll]
  );

  return (
    <>
      <div
        ref={containerRef}
        className={joinClassNames(
          'yokan-virtual-table-shell',
          containerClassName
        )}
        style={{
          flex: 1,
          minWidth: '100%',
          minHeight: 0,
          display: 'flex',
          flexDirection: 'column',
          overflow: 'visible',
          ...containerStyle,
        }}
      >
        <Table<RecordType>
          {...rest}
          className={joinClassNames(
            'yokan-flex-table',
            'yokan-virtual-table',
            className
          )}
          columns={columns}
          dataSource={records}
          onRow={mergedOnRow}
          onScroll={handleScroll}
          pagination={pagination}
          rowClassName={mergedRowClassName}
          scroll={mergedScroll}
          style={
            {
              ...style,
              '--yokan-virtual-row-height': `${rowHeight}px`,
            } as React.CSSProperties
          }
          tableLayout={rest.tableLayout ?? 'fixed'}
          virtual={shouldUseVirtual}
        />
      </div>

      {renderDetail && (
        <Drawer
          destroyOnHidden
          onClose={() => setDetailRecord(null)}
          open={detailRecord !== null}
          title={resolveDetailTitle(detailRecord, detailTitle)}
          width={960}
        >
          {detailRecord ? renderDetail(detailRecord) : null}
        </Drawer>
      )}
    </>
  );
}
