"use client";

import React, { useCallback, useEffect, useMemo, useState } from "react";
import { App, Button, Modal, Tag } from "antd";
import {
  CopyOutlined,
  ReloadOutlined,
  SendOutlined,
} from "@ant-design/icons";
import apiService from "@/app/api/apiService";
import {
  DEFAULT_REPLAY_META,
  DEFAULT_REPLAY_TIMEOUT_MS,
  type POCReplayMeta,
  getReplayDraft,
} from "./pocResultRepeater";

interface POCResultRepeaterModalProps {
  open: boolean;
  result: any | null;
  onClose: () => void;
  title?: string;
}

const severityTagColor = (severity?: string) => {
  switch ((severity || "").toLowerCase()) {
    case "critical":
      return "red";
    case "high":
      return "volcano";
    case "medium":
      return "gold";
    case "low":
      return "blue";
    case "info":
      return "default";
    default:
      return "default";
  }
};

export default function POCResultRepeaterModal({
  open,
  result,
  onClose,
  title = "POC Repeater 调试",
}: POCResultRepeaterModalProps) {
  const { message } = App.useApp();
  const [requestRaw, setRequestRaw] = useState("");
  const [originalRequestRaw, setOriginalRequestRaw] = useState("");
  const [responseRaw, setResponseRaw] = useState("");
  const [originalResponseRaw, setOriginalResponseRaw] = useState("");
  const [defaultUrl, setDefaultUrl] = useState("");
  const [sourceHint, setSourceHint] = useState("");
  const [replayMeta, setReplayMeta] =
    useState<POCReplayMeta>(DEFAULT_REPLAY_META);
  const [sending, setSending] = useState(false);

  useEffect(() => {
    if (!open) return;
    if (!result) {
      setRequestRaw("");
      setOriginalRequestRaw("");
      setResponseRaw("");
      setOriginalResponseRaw("");
      setDefaultUrl("");
      setSourceHint("");
      setReplayMeta(DEFAULT_REPLAY_META);
      return;
    }

    const draft = getReplayDraft(result);
    const response =
      result?.response ||
      result?.metadata?.http_response ||
      result?.http_response ||
      "";
    setRequestRaw(draft.requestRaw);
    setOriginalRequestRaw(draft.requestRaw);
    setResponseRaw(response);
    setOriginalResponseRaw(response);
    setDefaultUrl(draft.defaultUrl);
    setSourceHint(draft.sourceHint);
    setReplayMeta(DEFAULT_REPLAY_META);
  }, [open, result]);

  const targetDisplay = useMemo(
    () =>
      replayMeta.parsedUrl ||
      defaultUrl ||
      result?.target ||
      result?.matched_at ||
      result?.metadata?.matched_url ||
      "-",
    [defaultUrl, replayMeta.parsedUrl, result],
  );

  const copyToClipboard = useCallback(
    async (text: string, label: string) => {
      if (!text) {
        message.warning(`${label}为空`);
        return;
      }
      try {
        await navigator.clipboard.writeText(text);
        message.success(`${label}已复制`);
      } catch {
        message.error(`复制${label}失败`);
      }
    },
    [message],
  );

  const handleResetReplay = useCallback(() => {
    setRequestRaw(originalRequestRaw);
    setResponseRaw(originalResponseRaw);
    setReplayMeta(DEFAULT_REPLAY_META);
  }, [originalRequestRaw, originalResponseRaw]);

  const handleReplayRequest = useCallback(async () => {
    if (!requestRaw.trim()) {
      message.error("请先填写 raw HTTP 请求");
      return;
    }

    setSending(true);
    setReplayMeta((previous) => ({ ...previous, error: undefined }));
    try {
      const response = await apiService.poc.replay({
        request_raw: requestRaw,
        default_url: defaultUrl,
        timeout_ms: DEFAULT_REPLAY_TIMEOUT_MS,
      });
      const payload = response?.data;
      if (!payload?.success) {
        const errorMessage =
          payload?.message || payload?.error || "请求重放失败";
        setReplayMeta((previous) => ({
          ...previous,
          error: errorMessage,
        }));
        message.error(errorMessage);
        return;
      }

      const data = payload?.data || {};
      setRequestRaw(data.request_raw || requestRaw);
      setResponseRaw(data.response_raw || "");
      setReplayMeta({
        parsedUrl: data.parsed_url || defaultUrl,
        statusCode:
          typeof data.status_code === "number" ? data.status_code : undefined,
        durationMs:
          typeof data.duration_ms === "number" ? data.duration_ms : undefined,
        truncated: Boolean(data.truncated),
        contentType: data.content_type,
        contentSize:
          typeof data.content_size === "number" ? data.content_size : undefined,
      });
      message.success("请求已重放，可继续修改后再次发送");
    } catch (error: any) {
      const errorMessage =
        error?.response?.data?.message ||
        error?.response?.data?.error ||
        error?.message ||
        "请求重放失败";
      setReplayMeta((previous) => ({
        ...previous,
        error: errorMessage,
      }));
      message.error(errorMessage);
    } finally {
      setSending(false);
    }
  }, [defaultUrl, message, requestRaw]);

  return (
    <Modal
      title={title}
      open={open}
      onCancel={onClose}
      footer={null}
      width={1320}
      style={{ top: 20 }}
      styles={{
        body: {
          padding: 12,
          height: "78vh",
          overflow: "hidden",
        },
      }}
      className="poc-result-repeater-modal"
      destroyOnHidden
    >
      {result ? (
        <div className="poc-result-repeater-shell">
          <div className="misc-primary-toolbar poc-result-repeater-toolbar">
            <div className="misc-primary-target">
              <span className="misc-primary-label">调试目标</span>
              <div className="poc-result-repeater-target">
                <span className="poc-result-repeater-target-url">
                  {targetDisplay}
                </span>
                {(result?.severity || result?.info?.severity) ? (
                  <Tag
                    color={severityTagColor(
                      result?.severity || result?.info?.severity,
                    )}
                  >
                    {result?.severity || result?.info?.severity}
                  </Tag>
                ) : null}
                {result?.matcher_name || result?.["matcher-name"] ? (
                  <Tag color="cyan">
                    {result?.matcher_name || result?.["matcher-name"]}
                  </Tag>
                ) : null}
                {result?.vulnerability ||
                result?.name ||
                result?.template_id ||
                result?.["template-id"] ? (
                  <Tag color="geekblue">
                    {result?.vulnerability ||
                      result?.name ||
                      result?.template_id ||
                      result?.["template-id"]}
                  </Tag>
                ) : null}
              </div>
              <span className="misc-primary-hint">{sourceHint}</span>
            </div>
            <div className="misc-primary-actions">
              <Button
                size="small"
                icon={<SendOutlined />}
                type="primary"
                loading={sending}
                onClick={handleReplayRequest}
                className="poc-primary-btn"
              >
                发送
              </Button>
              <Button
                size="small"
                icon={<ReloadOutlined />}
                onClick={handleResetReplay}
                disabled={!originalRequestRaw}
              >
                恢复原始
              </Button>
              <Button
                size="small"
                icon={<CopyOutlined />}
                onClick={() => copyToClipboard(requestRaw, "请求包")}
              >
                复制请求
              </Button>
              <Button
                size="small"
                icon={<CopyOutlined />}
                onClick={() => copyToClipboard(responseRaw, "响应包")}
              >
                复制响应
              </Button>
            </div>
          </div>

          {replayMeta.error ? (
            <div className="app-message-strip error">
              <div>
                <div style={{ fontWeight: 600 }}>请求发送失败</div>
                <div>{replayMeta.error}</div>
              </div>
            </div>
          ) : null}

          <div className="app-split-layout poc-result-repeater-layout">
            <div className="app-split-column secondary">
              <div className="tool-pane poc-result-repeater-pane">
                <div className="tool-pane-header">
                  <div className="tool-pane-title">
                    <span>请求包 (raw)</span>
                  </div>
                  <div className="tool-pane-meta">
                    <span>可直接修改 Host / Path / Body 后再次发送</span>
                  </div>
                </div>
                <div className="tool-pane-body poc-result-repeater-pane-body">
                  <textarea
                    value={requestRaw}
                    onChange={(event) => setRequestRaw(event.target.value)}
                    className="poc-result-repeater-editor"
                    spellCheck={false}
                    wrap="off"
                    placeholder={`GET / HTTP/1.1\r\nHost: example.com\r\n\r\n`}
                  />
                </div>
              </div>
            </div>

            <div className="app-split-column secondary poc-result-repeater-right">
              <div className="tool-pane poc-result-repeater-pane">
                <div className="tool-pane-header">
                  <div className="tool-pane-title">
                    <span>响应包 (raw)</span>
                  </div>
                  <div className="tool-pane-meta">
                    {typeof replayMeta.statusCode === "number" ? (
                      <Tag
                        color={
                          replayMeta.statusCode >= 200 &&
                          replayMeta.statusCode < 300
                            ? "success"
                            : replayMeta.statusCode >= 400
                              ? "error"
                              : "processing"
                        }
                      >
                        {replayMeta.statusCode}
                      </Tag>
                    ) : null}
                    {typeof replayMeta.durationMs === "number" ? (
                      <span>{replayMeta.durationMs}ms</span>
                    ) : null}
                    {typeof replayMeta.contentSize === "number" ? (
                      <span>{replayMeta.contentSize}B</span>
                    ) : null}
                    {replayMeta.truncated ? (
                      <Tag color="warning">已截断</Tag>
                    ) : null}
                  </div>
                </div>
                <div className="tool-pane-body poc-result-repeater-pane-body">
                  <pre className="poc-result-repeater-response">
                    {responseRaw || "暂无响应数据，点击发送开始调试。"}
                  </pre>
                </div>
              </div>

              <div className="tool-pane poc-result-repeater-meta-pane">
                <div className="tool-pane-header">
                  <div className="tool-pane-title">
                    <span>元数据</span>
                  </div>
                  <div className="tool-pane-meta">
                    {replayMeta.contentType ? (
                      <span>{replayMeta.contentType}</span>
                    ) : (
                      <span>匹配信息 / 原始 metadata</span>
                    )}
                  </div>
                </div>
                <div className="tool-pane-body">
                  <pre className="poc-result-repeater-json">
                    {JSON.stringify(result?.metadata || result, null, 2)}
                  </pre>
                </div>
              </div>
            </div>
          </div>
        </div>
      ) : null}
    </Modal>
  );
}
