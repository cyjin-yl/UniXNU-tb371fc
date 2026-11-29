/* Test-only access to real libapfs structures on disposable fixture images. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "apfs/apfs.h"
#include "apfs/image.h"

char endianness = IS_LITTLE_ENDIAN;

static int change_doc_id(apfs_vol_t *v, int add) {
	apfs_inode_t inode;
	uint8_t value[4];
	int ret = apfs_inode_read(v, ROOT_DIR_INO_NUM, &inode);
	if(ret < 0)
		return ret;
	if(add) {
		apfs_put32(value, 3);
		ret = apfs_inode_xf_set(&inode, INO_EXT_TYPE_DOCUMENT_ID, XF_DO_NOT_COPY,
			value, sizeof(value));
		v->sb->apfs_next_doc_id = LE32(4);
	} else {
		apfs_inode_xf_del(&inode, INO_EXT_TYPE_DOCUMENT_ID);
	}
	if(ret == APFS_OK)
		ret = apfs_inode_write(v, &inode);
	apfs_inode_release(&inode);
	return ret;
}

static int check_unknown_index(apfs_vol_t *v) {
	apfs_superblock_t *s = v->sb;
	uint8_t saved[40], expect[40];
	unsigned i;
	int ret = apfs_vol_mark_dirty(v);
	if(ret < 0)
		return ret;
	memcpy(saved, &s->apfs_doc_id_index_xid, sizeof(saved));
	for(i = 0; i != 5; ++i) {
		memcpy(&s->apfs_doc_id_index_xid, saved, sizeof(saved));
		switch(i) {
		case 0: s->apfs_doc_id_index_flags = LE32(1); break;
		case 1: s->apfs_doc_id_tree_type = LE32(1); break;
		case 2: s->apfs_doc_id_tree_oid = LE64(123); break;
		case 3: s->apfs_prev_doc_id_tree_oid = LE64(124); break;
		case 4: s->apfs_doc_id_fixup_cursor = LE64(125); break;
		}
		memcpy(expect, &s->apfs_doc_id_index_xid, sizeof(expect));
		ret = apfs_vol_update_empty_doc_index(v);
		if(ret != APFS_OK || memcmp(expect, &s->apfs_doc_id_index_xid, sizeof(expect)))
			return APFS_ECORRUPT;
	}
	memcpy(&s->apfs_doc_id_index_xid, saved, sizeof(saved));
	puts("{\"preserved_unknown_index_states\":5}");
	return APFS_OK;
}

int main(int argc, char **argv) {
	io_func *io;
	apfs_nx_t *nx = NULL;
	apfs_vol_t *v = NULL;
	int ret, writable, save = 0;
	if(argc < 3 || argc > 4)
		return 2;
	writable = strcmp(argv[2], "stats") != 0;
	io = apfs_rawfile_open(argv[1], writable);
	if(!io)
		return 2;
	ret = apfs_nx_open(&nx, io, 0, writable);
	if(ret == APFS_OK)
		ret = argc == 4 ? apfs_vol_open_snapshot(nx, 0, argv[3], &v)
			: apfs_vol_open(nx, 0, &v);
	if(ret != APFS_OK)
		goto out;
	if(!strcmp(argv[2], "stats")) {
		apfs_superblock_t *s = v->sb;
		printf("{\"block_size\":%u,\"paddr\":%llu,\"xid\":%llu,"
			"\"fs_alloc_count\":%llu,\"allocated\":%llu,\"freed\":%llu,"
			"\"doc_xid\":%llu,\"doc_flags\":%u,\"doc_tree\":%llu,"
			"\"prev_doc_tree\":%llu,\"fs_nodes\":%llu,\"extref_nodes\":%llu,"
			"\"omap_nodes\":%llu,\"snapmeta_nodes\":%llu}\n",
			nx->bs, (unsigned long long)v->paddr,
			(unsigned long long)LE64(s->apfs_o.o_xid),
			(unsigned long long)LE64(s->apfs_fs_alloc_count),
			(unsigned long long)LE64(s->apfs_total_blocks_alloced),
			(unsigned long long)LE64(s->apfs_total_blocks_freed),
			(unsigned long long)LE64(s->apfs_doc_id_index_xid),
			LE32(s->apfs_doc_id_index_flags),
			(unsigned long long)LE64(s->apfs_doc_id_tree_oid),
			(unsigned long long)LE64(s->apfs_prev_doc_id_tree_oid),
			(unsigned long long)v->fs.info.bt_node_count,
			(unsigned long long)v->extref.info.bt_node_count,
			(unsigned long long)v->omap.tree.info.bt_node_count,
			(unsigned long long)v->snapmeta.info.bt_node_count);
	} else if(!strcmp(argv[2], "doc-add") || !strcmp(argv[2], "doc-remove") ||
		!strcmp(argv[2], "doc-add-after-flush")) {
		ret = apfs_vol_mark_dirty(v);
		if(ret == APFS_OK && !strcmp(argv[2], "doc-add-after-flush"))
			ret = apfs_vol_flush(v);
		if(ret == APFS_OK)
			ret = change_doc_id(v, strcmp(argv[2], "doc-remove") != 0);
		save = ret == APFS_OK;
	} else if(!strcmp(argv[2], "unknown-index")) {
		ret = check_unknown_index(v);
	} else if(!strcmp(argv[2], "malformed-inode")) {
		uint8_t key[8], value[8] = {0};
		ret = apfs_vol_mark_dirty(v);
		apfs_key_hdr(key, ROOT_DIR_INO_NUM, APFS_TYPE_INODE);
		if(ret == APFS_OK)
			ret = apfs_bt_insert(&v->fs, key, sizeof(key), value, sizeof(value));
		if(ret == APFS_OK)
			ret = apfs_nx_commit(nx);
		if(ret == APFS_ECORRUPT) {
			puts("{\"rejected_malformed_inode_before_commit\":true}");
			ret = APFS_OK;
		} else {
			ret = APFS_EINVAL;
		}
	} else {
		ret = APFS_EINVAL;
	}
out:
	if(nx) {
		int close_ret;
		if(!save)
			nx->txn = 0;
		if(argc == 4 && v)
			apfs_vol_close(v);
		close_ret = apfs_nx_close(nx);
		if(ret == APFS_OK)
			ret = close_ret;
	}
	io->close(io);
	if(ret != APFS_OK)
		fprintf(stderr, "fixture operation failed: %d\n", ret);
	return ret == APFS_OK ? 0 : 1;
}
