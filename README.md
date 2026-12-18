# ChatGPT外部長期記憶キット

ChatGPTに「自分専用の長期記憶」を持たせるための、小さなサーバー一式です。
記憶はあなたのCloudflareアカウントの中だけに保存されます。配布者のサーバーには何も送られません。

## 導入の前に（登録前の確認）

CloudflareやGitHubに登録する前に、パソコンのブラウザで ChatGPT の **Plugins** ページ
（chatgpt.com/plugins）を開き、＋ボタンの中に **Add custom MCP server** があるか確認してください。
なければ、登録に進まずここで止めてください（プランにより使えない場合があります。
公式に明記された対応プランは Business／Enterprise／Edu です。
項目が見えることは、書き込みまでできる保証ではありません）。

## 導入（ボタン1つ）

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/teletochi/chatgpt-long-term-memory-kit)

1. 上のボタンを押す（CloudflareとGitHubのアカウントが必要です。どちらも無料で作れます）
2. 設定画面で **MEMORY_PASSWORD** に、あなただけの「記憶パスワード」（8文字以上）を入力する
   - このパスワードはチャットに貼らないでください。入力するのはこの設定画面と、後で出る許可画面だけです
3. デプロイが終わったら、表示されたURL（`https://〜.workers.dev`）を開く
   - ページに「ChatGPTに登録するURL」（末尾 `/mcp`）が表示されます
4. パソコンのブラウザで ChatGPT の **Plugins** ページを開き、＋ボタン → **Add custom MCP server**
   - 名前：`長期記憶`（自由）
   - Server URL：手順3のURL（`/mcp` まで）
   - Authentication：**OAuth**
   - リスク警告を読んで同意し、**Create as a plugin**
5. 許可画面が出たら、手順2の記憶パスワードを入力して「許可する」
6. プラグインをインストールし、新しいチャットで `@長期記憶` と打って選んでから
   「テストとして『好きな飲み物はコーヒー』と覚えて」と頼んでみてください

詳しい案内は、配布プロンプトをChatGPTに貼ると、ChatGPT自身が1ステップずつ案内してくれます。

## 仕組み（知りたい人向け）

- Cloudflare Workers + D1（どちらも無料枠で運用できます）
- MCP（Model Context Protocol）でChatGPTと接続。ツールは検索・追加・取得・訂正・一覧・削除・完全削除の7つ
- 接続の許可はOAuth 2.1 + 記憶パスワード。パスワードを知らない人は読み書きできません
- 訂正・通常削除の前の内容は履歴として残ります。履歴も含めて消したい場合は完全削除（memory_erase）を使ってください（元に戻せません）
- 記憶データはあなたのCloudflare内だけに保存され、配布者には送信されません。ただしChatGPTが記憶を使うとき、その内容はChatGPT（OpenAI）側へ渡ります

## 注意

- ChatGPTのプランによっては、カスタムMCPサーバーの追加や書き込みが使えない場合があります
- 接続の追加はパソコンのブラウザ（Web版ChatGPT）でのみ行えます
- パスワードやトークンをチャットに貼らないでください
