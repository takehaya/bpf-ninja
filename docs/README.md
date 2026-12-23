# Documentation

- [bpf-ninja ドキュメント（日本語）](ja/README.md)
- [bpf-ninja documentation (English)](en/README.md)
- [Published documentation site](https://profile.takemio.net/bpf-ninja/)

## 特定の版を読む

サイトには `main` と、新しいものから最大 8 個のリリースの本があります。
サイト上部の `main` を押すと、これらの版を切り替えられます。
切り替え先の本に同じ記事がない場合は、その本のトップに移動します。
ほかのリリースタグか、先頭 7 桁以上のコミットハッシュを入力すると、その版の同じ記事のソースを GitHub で開きます。
その版に記事のファイルがなければ、GitHub は 404 を表示します。

見出しへのリンクを開いてから版を選ぶ画面で固定URLをコピーすると、その節を指す URL が得られます。
`main` では、公開中のコミットにある記事のソースを GitHub で指す URL です。
リリースの本では、サイト上のその版の URL です。

以前のサイトが公開した `commit/<ハッシュ>/` の URL は、GitHub の同じ記事に移動します。
本でなくなったリリースの URL も同様です。
見出しのアンカーは GitHub と mdBook でほぼ同じですが、Γ のような ASCII 以外の大文字を含む見出しでは異なります。
そのような節を指す古い URL では、GitHub は記事の先頭を表示します。
たとえば、[v0.35.0 の手順](https://profile.takemio.net/bpf-ninja/v0.35.0/ja/handtest.html)と[5903107f 時点の同じ記事](https://github.com/takehaya/bpf-ninja/blob/5903107f/docs/ja/handtest.md)を比べられます。

## Read a specific version

The site has books for `main` and the newest releases, up to eight.
Open `main` in the toolbar to switch between them.
If the book you switch to lacks the article, the site opens that book's home page.
Enter another release tag, or at least seven digits of a commit hash, to open the same article's source on GitHub at that revision.
If the file did not exist at that revision, GitHub shows its 404 page.

Follow a heading link, then choose Copy permalink in the version dialog to copy an address for that section.
On `main`, it points to the article's source on GitHub at the deployed commit.
In a release book, it is the page's address on this site.

Addresses of the form `commit/<hash>/` that the site published before open the same article on GitHub.
So do the addresses of releases that are no longer books.
GitHub and mdBook give most headings the same anchor, but they differ for headings with non-ASCII capitals such as Γ.
An old address of such a section opens the top of the article on GitHub.
For example, compare the [v0.35.0 walkthrough](https://profile.takemio.net/bpf-ninja/v0.35.0/en/handtest.html) with the [same article at 5903107f](https://github.com/takehaya/bpf-ninja/blob/5903107f/docs/en/handtest.md).
